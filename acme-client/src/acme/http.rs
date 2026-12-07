//! Transporte HTTPS y manejo de nonces.
//!
//! Cada POST a la CA lleva un nonce de un solo uso (anti-replay, RFC 8555 §6.5).
//! La CA entrega uno nuevo en el header `Replay-Nonce` de **cada** respuesta,
//! así que se guardan todos y solo se pide uno a `newNonce` cuando no queda ninguno.
//! Si la CA rechaza un nonce (`badNonce`), la petición se firma de nuevo con otro.

use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::Value;

use super::{AcmeError, Problem};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Method {
    Get,
    Head,
    Post,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn json<T: DeserializeOwned>(&self, url: &str) -> Result<T, AcmeError> {
        serde_json::from_slice(&self.body)
            .map_err(|e| AcmeError::Protocol(format!("JSON inválido de {url}: {e}")))
    }

    /// `Retry-After` en segundos, si la CA lo mandó (RFC 8555 §8.2).
    pub fn retry_after(&self) -> Option<Duration> {
        self.header("Retry-After")?
            .trim()
            .parse::<u64>()
            .ok()
            .map(Duration::from_secs)
    }

    fn problem(&self) -> Problem {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| Problem {
            kind: "about:blank".into(),
            detail: String::from_utf8_lossy(&self.body)
                .chars()
                .take(200)
                .collect(),
            status: Some(self.status),
            subproblems: vec![],
        })
    }
}

/// Lo mínimo que el cliente necesita de HTTP. Separarlo permite probar toda la
/// máquina de estados con una CA simulada, sin red.
pub trait Transport {
    fn request(
        &self,
        method: Method,
        url: &str,
        body: Option<Vec<u8>>,
        accept: Option<&str>,
    ) -> Result<HttpResponse, AcmeError>;
}

/// Transporte real con reqwest + rustls.
pub struct ReqwestTransport {
    client: reqwest::blocking::Client,
}

impl ReqwestTransport {
    /// `extra_root_pem`: CA adicional en la que confiar. Pebble usa un certificado TLS
    /// firmado por su propia "minica", que ningún sistema trae instalada.
    pub fn new(extra_root_pem: Option<&[u8]>) -> Result<Self, AcmeError> {
        let mut builder = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("acme-client-rust/", env!("CARGO_PKG_VERSION")));
        if let Some(pem) = extra_root_pem {
            let cert = reqwest::Certificate::from_pem(pem)
                .map_err(|e| AcmeError::Crypto(format!("CA TLS inválida: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }
        let client = builder.build().map_err(|e| AcmeError::Http {
            url: String::new(),
            detail: e.to_string(),
        })?;
        Ok(Self { client })
    }
}

impl Transport for ReqwestTransport {
    fn request(
        &self,
        method: Method,
        url: &str,
        body: Option<Vec<u8>>,
        accept: Option<&str>,
    ) -> Result<HttpResponse, AcmeError> {
        let mut req = match method {
            Method::Get => self.client.get(url),
            Method::Head => self.client.head(url),
            Method::Post => self
                .client
                .post(url)
                .header("Content-Type", "application/jose+json"),
        };
        if let Some(accept) = accept {
            req = req.header("Accept", accept);
        }
        if let Some(body) = body {
            req = req.body(body);
        }
        let net = |e: reqwest::Error| AcmeError::Http {
            url: url.to_string(),
            detail: error_chain(&e),
        };
        let resp = req.send().map_err(net)?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    v.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        let body = resp.bytes().map_err(net)?.to_vec();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// "error sending request" no dice nada: la causa real está en la cadena de `source()`.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut msg = e.to_string();
    let mut cur = e.source();
    while let Some(s) = cur {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        cur = s.source();
    }
    msg
}

/// HTTP con nonces: el único camino por el que el cliente habla con la CA.
pub struct AcmeHttp<T> {
    transport: T,
    new_nonce_url: String,
    nonces: Vec<String>,
    /// Cuántas veces se reintenta una petición por `badNonce` antes de rendirse.
    pub max_bad_nonce_retries: u32,
    /// Reintentos por `badNonce` hechos hasta ahora (para el informe final).
    pub bad_nonce_retries: u32,
}

impl<T: Transport> AcmeHttp<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            new_nonce_url: String::new(),
            nonces: Vec::new(),
            max_bad_nonce_retries: 5,
            bad_nonce_retries: 0,
        }
    }

    pub fn set_new_nonce_url(&mut self, url: &str) {
        self.new_nonce_url = url.to_string();
    }

    pub fn pooled_nonces(&self) -> usize {
        self.nonces.len()
    }

    fn harvest(&mut self, resp: &HttpResponse) {
        if let Some(n) = resp.header("Replay-Nonce")
            && !n.is_empty()
        {
            self.nonces.push(n.to_string());
        }
    }

    /// GET sin firmar: solo para el directorio (RFC 8555 §7.1.1).
    pub fn get_json(&mut self, url: &str) -> Result<Value, AcmeError> {
        let resp = self.transport.request(Method::Get, url, None, None)?;
        self.harvest(&resp);
        if resp.status >= 400 {
            return Err(AcmeError::Problem {
                url: url.into(),
                status: resp.status,
                problem: resp.problem(),
            });
        }
        resp.json(url)
    }

    fn take_nonce(&mut self) -> Result<String, AcmeError> {
        if let Some(n) = self.nonces.pop() {
            return Ok(n);
        }
        if self.new_nonce_url.is_empty() {
            return Err(AcmeError::Protocol(
                "falta la URL newNonce del directorio".into(),
            ));
        }
        let url = self.new_nonce_url.clone();
        let resp = self.transport.request(Method::Head, &url, None, None)?;
        resp.header("Replay-Nonce")
            .filter(|n| !n.is_empty())
            .map(str::to_string)
            .ok_or_else(|| AcmeError::Protocol(format!("{url} no devolvió Replay-Nonce")))
    }

    /// POST firmado. `sign` recibe el nonce y devuelve el JWS: se llama de nuevo
    /// con otro nonce si la CA contesta `badNonce`.
    pub fn post(
        &mut self,
        url: &str,
        accept: Option<&str>,
        sign: &dyn Fn(&str) -> Value,
        on_retry: &mut dyn FnMut(u32),
    ) -> Result<HttpResponse, AcmeError> {
        let mut attempt = 0;
        loop {
            let nonce = self.take_nonce()?;
            let body = sign(&nonce).to_string().into_bytes();
            let resp = self
                .transport
                .request(Method::Post, url, Some(body), accept)?;
            self.harvest(&resp);
            if resp.status < 400 {
                return Ok(resp);
            }
            let problem = resp.problem();
            if problem.short_kind() == "badNonce" && attempt < self.max_bad_nonce_retries {
                attempt += 1;
                self.bad_nonce_retries += 1;
                on_retry(attempt);
                continue;
            }
            return Err(AcmeError::Problem {
                url: url.into(),
                status: resp.status,
                problem,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    /// Transporte guionado: devuelve respuestas en orden y anota lo que recibió.
    struct Script {
        replies: RefCell<VecDeque<HttpResponse>>,
        seen: RefCell<Vec<(Method, String, Option<String>)>>,
    }

    fn reply(status: u16, nonce: Option<&str>, body: &str) -> HttpResponse {
        let mut headers = vec![];
        if let Some(n) = nonce {
            headers.push(("replay-nonce".to_string(), n.to_string()));
        }
        HttpResponse {
            status,
            headers,
            body: body.as_bytes().to_vec(),
        }
    }

    impl Transport for &Script {
        fn request(
            &self,
            m: Method,
            url: &str,
            body: Option<Vec<u8>>,
            _a: Option<&str>,
        ) -> Result<HttpResponse, AcmeError> {
            self.seen.borrow_mut().push((
                m,
                url.into(),
                body.map(|b| String::from_utf8(b).unwrap()),
            ));
            self.replies
                .borrow_mut()
                .pop_front()
                .ok_or_else(|| AcmeError::Protocol("guion agotado".into()))
        }
    }

    fn script(replies: Vec<HttpResponse>) -> Script {
        Script {
            replies: RefCell::new(replies.into()),
            seen: RefCell::new(vec![]),
        }
    }

    #[test]
    fn pide_nonce_solo_cuando_no_hay_y_reusa_los_de_las_respuestas() {
        let s = script(vec![
            reply(200, Some("n1"), ""),   // HEAD newNonce
            reply(201, Some("n2"), "{}"), // POST 1: devuelve n2
            reply(200, Some("n3"), "{}"), // POST 2 usa n2, sin HEAD
        ]);
        let mut http = AcmeHttp::new(&s);
        http.set_new_nonce_url("https://ca/nonce");
        let sign = |n: &str| serde_json::json!({ "nonce": n });
        http.post("https://ca/a", None, &sign, &mut |_| {}).unwrap();
        http.post("https://ca/b", None, &sign, &mut |_| {}).unwrap();
        let seen = s.seen.borrow();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].0, Method::Head);
        assert!(seen[1].2.as_ref().unwrap().contains("n1"));
        assert!(seen[2].2.as_ref().unwrap().contains("n2"));
        assert_eq!(http.pooled_nonces(), 1);
    }

    #[test]
    fn bad_nonce_se_reintenta_con_el_nonce_nuevo() {
        let bad = r#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"JWS has an invalid anti-replay nonce","status":400}"#;
        let s = script(vec![
            reply(200, Some("n1"), ""),
            reply(400, Some("n2"), bad),
            reply(200, Some("n3"), "{}"),
        ]);
        let mut http = AcmeHttp::new(&s);
        http.set_new_nonce_url("https://ca/nonce");
        let mut retries = vec![];
        let resp = http
            .post(
                "https://ca/a",
                None,
                &|n| serde_json::json!({ "nonce": n }),
                &mut |a| retries.push(a),
            )
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(retries, vec![1]);
        assert!(s.seen.borrow()[2].2.as_ref().unwrap().contains("n2"));
        assert_eq!(http.bad_nonce_retries, 1);
    }

    #[test]
    fn bad_nonce_tiene_limite_y_otros_errores_no_se_reintentan() {
        let bad = r#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"x"}"#;
        let s = script(vec![
            reply(400, Some("a"), bad),
            reply(400, Some("b"), bad),
            reply(400, Some("c"), bad),
        ]);
        let mut http = AcmeHttp::new(&s);
        http.nonces.push("n0".into());
        http.max_bad_nonce_retries = 2;
        let err = http
            .post("https://ca/a", None, &|n| serde_json::json!(n), &mut |_| {})
            .unwrap_err();
        assert!(matches!(err, AcmeError::Problem { status: 400, .. }));

        let malformed = r#"{"type":"urn:ietf:params:acme:error:malformed","detail":"no"}"#;
        let s = script(vec![reply(400, Some("z"), malformed)]);
        let mut http = AcmeHttp::new(&s);
        http.nonces.push("n0".into());
        match http
            .post("https://ca/a", None, &|n| serde_json::json!(n), &mut |_| {})
            .unwrap_err()
        {
            AcmeError::Problem { problem, .. } => assert_eq!(problem.short_kind(), "malformed"),
            e => panic!("error inesperado: {e}"),
        }
        assert_eq!(s.seen.borrow().len(), 1);
    }

    #[test]
    fn sin_new_nonce_ni_replay_nonce_es_error_claro() {
        let s = script(vec![]);
        let mut http = AcmeHttp::new(&s);
        assert!(
            http.post("u", None, &|n| serde_json::json!(n), &mut |_| {})
                .is_err()
        );
        let s = script(vec![reply(200, None, "")]);
        let mut http = AcmeHttp::new(&s);
        http.set_new_nonce_url("https://ca/nonce");
        let err = http
            .post("u", None, &|n| serde_json::json!(n), &mut |_| {})
            .unwrap_err();
        assert!(err.to_string().contains("Replay-Nonce"));
    }

    #[test]
    fn retry_after_y_problema_no_json() {
        let r = HttpResponse {
            status: 200,
            headers: vec![("Retry-After".into(), "3".into())],
            body: vec![],
        };
        assert_eq!(r.retry_after(), Some(Duration::from_secs(3)));
        let r = HttpResponse {
            status: 502,
            headers: vec![],
            body: b"Bad Gateway".to_vec(),
        };
        let p = r.problem();
        assert_eq!(p.status, Some(502));
        assert_eq!(p.detail, "Bad Gateway");
    }
}
