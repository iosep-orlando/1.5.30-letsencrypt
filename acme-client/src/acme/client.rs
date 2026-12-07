//! Máquina de estados de RFC 8555.
//!
//! ```text
//! directorio → cuenta → orden ─┬─ por cada autorización:
//!                              │    challenge http-01 → publicar → avisar → esperar "valid"
//!                              └─ orden "ready" → finalize(CSR) → orden "valid" → certificado
//! ```
//!
//! Todo lo que no es GET al directorio va firmado (JWS) y con nonce: ver `http.rs`.

use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use super::challenge::{Http01Solver, http01_path};
use super::crypto::{AccountKey, b64url, certificate_request};
use super::http::{AcmeHttp, HttpResponse, Transport};
use super::{AcmeError, Event, Problem};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Directory {
    pub new_nonce: String,
    pub new_account: String,
    pub new_order: String,
    #[serde(default)]
    pub meta: DirectoryMeta,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DirectoryMeta {
    /// Perfiles de certificado que ofrece la CA (borrador IETF acme-profiles).
    #[serde(default)]
    pub profiles: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Identifier {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Order {
    pub status: String,
    pub identifiers: Vec<Identifier>,
    pub authorizations: Vec<String>,
    pub finalize: String,
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(default)]
    pub error: Option<Problem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Challenge {
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub error: Option<Problem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Authorization {
    pub status: String,
    pub identifier: Identifier,
    pub challenges: Vec<Challenge>,
}

/// Cuántas veces consultar un recurso que está en proceso y cuánto esperar
/// si la CA no manda `Retry-After`.
#[derive(Debug, Clone, Copy)]
pub struct PollPolicy {
    pub attempts: u32,
    pub default_wait: Duration,
    pub max_wait: Duration,
}

impl Default for PollPolicy {
    fn default() -> Self {
        Self {
            attempts: 30,
            default_wait: Duration::from_millis(500),
            max_wait: Duration::from_secs(10),
        }
    }
}

/// Resultado de una emisión.
#[derive(Debug, Clone)]
pub struct Issued {
    pub domains: Vec<String>,
    /// Certificado + intermedios, en PEM, tal como lo entrega la CA.
    pub chain_pem: String,
    pub key_pem: String,
    pub order_url: String,
    pub certificate_url: String,
}

type Sink<'a> = Box<dyn FnMut(&Event) + 'a>;
type Sleeper<'a> = Box<dyn Fn(Duration) + 'a>;

pub struct AcmeClient<'a, T> {
    http: AcmeHttp<T>,
    dir: Directory,
    dir_url: String,
    key: AccountKey,
    kid: Option<String>,
    poll: PollPolicy,
    profile: Option<String>,
    on_event: Sink<'a>,
    sleep: Sleeper<'a>,
}

impl<'a, T: Transport> AcmeClient<'a, T> {
    /// Descubre los endpoints de la CA (`GET /dir`, RFC 8555 §7.1.1).
    pub fn connect(transport: T, directory_url: &str, key: AccountKey) -> Result<Self, AcmeError> {
        let mut http = AcmeHttp::new(transport);
        let raw = http.get_json(directory_url)?;
        let dir: Directory = serde_json::from_value(raw)
            .map_err(|e| AcmeError::Protocol(format!("directorio incompleto: {e}")))?;
        http.set_new_nonce_url(&dir.new_nonce);
        Ok(Self {
            http,
            dir,
            dir_url: directory_url.to_string(),
            key,
            kid: None,
            poll: PollPolicy::default(),
            profile: Some("default".to_string()),
            on_event: Box::new(|_| {}),
            sleep: Box::new(std::thread::sleep),
        })
    }

    /// Recibe cada paso del protocolo; el primero es el directorio ya descubierto.
    pub fn on_event(mut self, f: impl FnMut(&Event) + 'a) -> Self {
        self.on_event = Box::new(f);
        let url = self.dir_url.clone();
        self.emit(Event::Directory { url });
        self
    }

    pub fn with_sleeper(mut self, f: impl Fn(Duration) + 'a) -> Self {
        self.sleep = Box::new(f);
        self
    }

    /// Perfil a pedir en cada orden. Solo se manda si el directorio lo anuncia:
    /// a una CA sin perfiles no se le agrega un campo que no conoce.
    /// Pebble, si no se pide ninguno, elige uno al azar (90 días o 6 días).
    pub fn with_profile(mut self, profile: Option<&str>) -> Self {
        self.profile = profile.map(str::to_string);
        self
    }

    pub fn with_poll_policy(mut self, p: PollPolicy) -> Self {
        self.poll = p;
        self
    }

    pub fn directory(&self) -> &Directory {
        &self.dir
    }

    pub fn bad_nonce_retries(&self) -> u32 {
        self.http.bad_nonce_retries
    }

    fn emit(&mut self, e: Event) {
        (self.on_event)(&e);
    }

    /// POST firmado: con `jwk` si todavía no hay cuenta, con `kid` después.
    fn signed(
        &mut self,
        url: &str,
        payload: Option<Value>,
        accept: Option<&str>,
    ) -> Result<HttpResponse, AcmeError> {
        let key = &self.key;
        let kid = self.kid.clone();
        let sign = |nonce: &str| key.sign(url, nonce, kid.as_deref(), payload.as_ref());
        let mut retries = Vec::new();
        let result = self.http.post(url, accept, &sign, &mut |a| retries.push(a));
        for attempt in retries {
            self.emit(Event::NonceRetry {
                url: url.to_string(),
                attempt,
            });
        }
        result
    }

    /// POST-as-GET (RFC 8555 §6.3): leer un recurso con una petición firmada.
    fn fetch<D: serde::de::DeserializeOwned>(
        &mut self,
        url: &str,
    ) -> Result<(D, HttpResponse), AcmeError> {
        let resp = self.signed(url, None, None)?;
        Ok((resp.json(url)?, resp))
    }

    /// Alta de cuenta, o recuperación si la clave ya tenía una (RFC 8555 §7.3).
    pub fn account(&mut self) -> Result<String, AcmeError> {
        if let Some(kid) = &self.kid {
            return Ok(kid.clone());
        }
        let url = self.dir.new_account.clone();
        let resp = self.signed(&url, Some(json!({ "termsOfServiceAgreed": true })), None)?;
        let kid = resp
            .header("Location")
            .ok_or_else(|| AcmeError::Protocol("newAccount sin header Location".into()))?
            .to_string();
        self.kid = Some(kid.clone());
        self.emit(Event::Account {
            kid: kid.clone(),
            created: resp.status == 201,
        });
        Ok(kid)
    }

    /// Consulta `url` hasta que `classify` diga que terminó. Respeta `Retry-After`.
    fn poll<D: serde::de::DeserializeOwned>(
        &mut self,
        url: &str,
        what: &str,
        status_of: impl Fn(&D) -> String,
        done: impl Fn(&D) -> bool,
    ) -> Result<D, AcmeError> {
        for attempt in 1..=self.poll.attempts {
            let (value, resp): (D, _) = self.fetch(url)?;
            let status = status_of(&value);
            if done(&value) {
                return Ok(value);
            }
            let wait = resp
                .retry_after()
                .unwrap_or(self.poll.default_wait)
                .min(self.poll.max_wait);
            self.emit(Event::Polling {
                what: what.to_string(),
                status,
                attempt,
                wait_ms: wait.as_millis() as u64,
            });
            (self.sleep)(wait);
        }
        Err(AcmeError::Timeout {
            what: what.to_string(),
            attempts: self.poll.attempts,
        })
    }

    /// Emite un certificado para `domains` (todos en el mismo certificado, como SAN).
    pub fn issue(
        &mut self,
        domains: &[String],
        solver: &mut dyn Http01Solver,
    ) -> Result<Issued, AcmeError> {
        if domains.is_empty() {
            return Err(AcmeError::Protocol(
                "no hay dominios para el certificado".into(),
            ));
        }
        self.account()?;

        // 1. Orden nueva (RFC 8555 §7.4).
        let identifiers: Vec<Value> = domains
            .iter()
            .map(|d| json!({ "type": "dns", "value": d }))
            .collect();
        let mut payload = json!({ "identifiers": identifiers });
        let profile = self
            .profile
            .clone()
            .filter(|p| self.dir.meta.profiles.contains_key(p));
        if let Some(p) = &profile {
            payload["profile"] = json!(p);
        }
        let new_order = self.dir.new_order.clone();
        let resp = self.signed(&new_order, Some(payload), None)?;
        let order_url = resp
            .header("Location")
            .ok_or_else(|| AcmeError::Protocol("newOrder sin header Location".into()))?
            .to_string();
        let order: Order = resp.json(&new_order)?;
        self.emit(Event::OrderCreated {
            url: order_url.clone(),
            domains: domains.to_vec(),
            profile,
        });

        // 2. Una autorización por dominio: resolver su challenge http-01.
        for authz_url in &order.authorizations {
            self.authorize(authz_url, solver)?;
        }

        // 3. Esperar a que la orden esté lista para el CSR.
        let order: Order = self.poll(
            &order_url,
            "orden",
            |o: &Order| o.status.clone(),
            |o| o.status != "pending",
        )?;
        if order.status != "ready" {
            return Err(AcmeError::OrderInvalid(order.error.unwrap_or_else(|| {
                Problem {
                    detail: format!("estado {} en vez de ready", order.status),
                    ..Default::default()
                }
            })));
        }

        // 4. Finalize: el CSR con una clave nueva, distinta de la de la cuenta.
        let req = certificate_request(domains)?;
        let csr_bytes = req.csr_der.len();
        self.signed(
            &order.finalize,
            Some(json!({ "csr": b64url(&req.csr_der) })),
            None,
        )?;
        self.emit(Event::Finalized { csr_bytes });
        let order: Order = self.poll(
            &order_url,
            "emisión",
            |o: &Order| o.status.clone(),
            |o| o.status != "processing",
        )?;
        let cert_url = match (order.status.as_str(), order.certificate) {
            ("valid", Some(url)) => url,
            (status, _) => {
                return Err(AcmeError::OrderInvalid(order.error.unwrap_or_else(|| {
                    Problem {
                        detail: format!("estado {status} sin certificado"),
                        ..Default::default()
                    }
                })));
            }
        };

        // 5. Descargar la cadena en PEM.
        let resp = self.signed(&cert_url, None, Some("application/pem-certificate-chain"))?;
        let chain_pem = String::from_utf8(resp.body)
            .map_err(|_| AcmeError::Protocol("el certificado no es texto PEM".into()))?;
        let chain_len = chain_pem.matches("-----BEGIN CERTIFICATE-----").count();
        if chain_len == 0 {
            return Err(AcmeError::Protocol(
                "la respuesta no trae ningún certificado".into(),
            ));
        }
        self.emit(Event::CertificateDownloaded {
            url: cert_url.clone(),
            pem_bytes: chain_pem.len(),
            chain_len,
        });
        Ok(Issued {
            domains: domains.to_vec(),
            chain_pem,
            key_pem: req.key_pem,
            order_url,
            certificate_url: cert_url,
        })
    }

    fn authorize(
        &mut self,
        authz_url: &str,
        solver: &mut dyn Http01Solver,
    ) -> Result<(), AcmeError> {
        let (authz, _): (Authorization, _) = self.fetch(authz_url)?;
        let domain = authz.identifier.value.clone();
        if authz.status == "valid" {
            // La CA recuerda autorizaciones recientes de la misma cuenta.
            self.emit(Event::AuthorizationValid { domain });
            return Ok(());
        }
        let challenge = authz
            .challenges
            .iter()
            .find(|c| c.kind == "http-01")
            .cloned()
            .ok_or_else(|| AcmeError::Protocol(format!("{domain} no ofrece challenge http-01")))?;
        let key_auth = self.key.key_authorization(&challenge.token);
        solver.present(&domain, &challenge.token, &key_auth)?;
        self.emit(Event::ChallengePublished {
            domain: domain.clone(),
            token: challenge.token.clone(),
            path: http01_path(&challenge.token),
        });

        // Con el token publicado se lo avisa a la CA (payload `{}`, no vacío) y se espera.
        let result = (|| {
            self.signed(&challenge.url, Some(json!({})), None)?;
            self.emit(Event::ChallengeTriggered {
                domain: domain.clone(),
                url: challenge.url.clone(),
            });
            self.poll(
                authz_url,
                &format!("autorización de {domain}"),
                |a: &Authorization| a.status.clone(),
                |a| a.status != "pending" && a.status != "processing",
            )
        })();
        // El token se retira siempre, también si algo falló.
        let cleanup = solver.cleanup(&domain, &challenge.token);
        let authz = result?;
        cleanup?;
        if authz.status != "valid" {
            let problem = authz
                .challenges
                .iter()
                .find(|c| c.kind == "http-01")
                .and_then(|c| c.error.clone())
                .unwrap_or_else(|| Problem {
                    detail: format!("estado {}", authz.status),
                    ..Default::default()
                });
            return Err(AcmeError::ChallengeFailed { domain, problem });
        }
        self.emit(Event::AuthorizationValid { domain });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::challenge::MemorySolver;
    use crate::acme::http::Method;
    use std::cell::RefCell;

    const CA: &str = "https://ca.test";

    /// CA simulada en memoria: implementa lo justo de RFC 8555 para recorrer
    /// el flujo entero, con demoras (`pending` + Retry-After) y fallos a pedido.
    #[derive(Default)]
    struct FakeCa {
        state: RefCell<State>,
    }

    #[derive(Default)]
    struct State {
        nonce: u32,
        used: Vec<String>,
        account_exists: bool,
        authz_polls_pending: u32,
        challenge_fails: bool,
        bad_nonce_once: bool,
        triggered: bool,
        finalized: bool,
        order_polls_processing: u32,
        requests: Vec<(Method, String)>,
        last_kid_header: Option<bool>,
        advertise_profiles: bool,
        order_profile: Option<Value>,
    }

    fn resp(status: u16, headers: &[(&str, &str)], body: Value) -> HttpResponse {
        HttpResponse {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.to_string().into_bytes(),
        }
    }

    fn protected(body: &[u8]) -> (Value, Value) {
        use base64::Engine;
        let jws: Value = serde_json::from_slice(body).unwrap();
        let dec = |s: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .unwrap()
        };
        let p: Value = serde_json::from_slice(&dec(jws["protected"].as_str().unwrap())).unwrap();
        let payload = jws["payload"].as_str().unwrap();
        let pl = if payload.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&dec(payload)).unwrap()
        };
        (p, pl)
    }

    impl Transport for &FakeCa {
        fn request(
            &self,
            m: Method,
            url: &str,
            body: Option<Vec<u8>>,
            _accept: Option<&str>,
        ) -> Result<HttpResponse, AcmeError> {
            let mut st = self.state.borrow_mut();
            st.requests.push((m, url.to_string()));
            st.nonce += 1;
            let nonce = format!("nonce-{}", st.nonce);
            let path = url.trim_start_matches(CA).to_string();
            if m == Method::Get && path == "/dir" {
                let mut dir = json!({
                    "newNonce": format!("{CA}/nonce"), "newAccount": format!("{CA}/acct"), "newOrder": format!("{CA}/order"),
                });
                if st.advertise_profiles {
                    dir["meta"] =
                        json!({"profiles": {"default": "90 días", "shortlived": "6 días"}});
                }
                return Ok(resp(200, &[], dir));
            }
            if m == Method::Head {
                return Ok(resp(200, &[("Replay-Nonce", &nonce)], Value::Null));
            }
            let (p, payload) = protected(body.as_deref().unwrap());
            let used_nonce = p["nonce"].as_str().unwrap().to_string();
            assert!(
                !st.used.contains(&used_nonce),
                "nonce reutilizado: {used_nonce}"
            );
            st.used.push(used_nonce);
            assert_eq!(
                p["url"], url,
                "el header url debe coincidir con la URL pedida"
            );
            if st.bad_nonce_once {
                st.bad_nonce_once = false;
                return Ok(resp(
                    400,
                    &[("Replay-Nonce", &nonce)],
                    json!({"type": "urn:ietf:params:acme:error:badNonce", "detail": "x"}),
                ));
            }
            st.last_kid_header = Some(p.get("kid").is_some());
            let h = |extra: &[(&'static str, String)]| {
                let mut v = vec![("Replay-Nonce", nonce.clone())];
                v.extend(extra.iter().cloned());
                v
            };
            let with = |status: u16, headers: Vec<(&str, String)>, body: Value| HttpResponse {
                status,
                headers: headers
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
                body: body.to_string().into_bytes(),
            };
            let order_body = |st: &State| {
                let status = if !st.triggered {
                    "pending"
                } else if st.challenge_fails {
                    "invalid"
                } else if !st.finalized {
                    "ready"
                } else if st.order_polls_processing > 0 {
                    "processing"
                } else {
                    "valid"
                };
                let mut o = json!({
                    "status": status,
                    "identifiers": [{"type": "dns", "value": "a.example.com"}],
                    "authorizations": [format!("{CA}/authz/1")],
                    "finalize": format!("{CA}/finalize/1"),
                });
                if status == "valid" {
                    o["certificate"] = json!(format!("{CA}/cert/1"));
                }
                o
            };
            Ok(match path.as_str() {
                "/acct" => {
                    assert!(p.get("jwk").is_some(), "el alta de cuenta va con jwk");
                    assert_eq!(payload["termsOfServiceAgreed"], true);
                    let code = if st.account_exists { 200 } else { 201 };
                    st.account_exists = true;
                    with(code, h(&[("Location", format!("{CA}/acct/7"))]), json!({"status": "valid"}))
                }
                "/order" => {
                    assert_eq!(p["kid"], format!("{CA}/acct/7"));
                    assert_eq!(payload["identifiers"][0]["type"], "dns");
                    st.order_profile = payload.get("profile").cloned();
                    with(201, h(&[("Location", format!("{CA}/order/1"))]), order_body(&st))
                }
                "/order/1" => {
                    if st.finalized && st.order_polls_processing > 0 {
                        let b = order_body(&st);
                        st.order_polls_processing -= 1;
                        with(200, h(&[("Retry-After", "1".into())]), b)
                    } else {
                        with(200, h(&[]), order_body(&st))
                    }
                }
                "/authz/1" => {
                    assert!(payload.is_null(), "POST-as-GET con payload vacío");
                    let status = if !st.triggered {
                        "pending"
                    } else if st.authz_polls_pending > 0 {
                        st.authz_polls_pending -= 1;
                        "pending"
                    } else if st.challenge_fails {
                        "invalid"
                    } else {
                        "valid"
                    };
                    let mut ch = json!({"type": "http-01", "url": format!("{CA}/chall/1"), "token": "tok-1", "status": status});
                    if status == "invalid" {
                        ch["error"] = json!({"type": "urn:ietf:params:acme:error:unauthorized", "detail": "The key authorization file from the server did not match"});
                    }
                    with(200, h(&[("Retry-After", "2".into())]), json!({
                        "status": status,
                        "identifier": {"type": "dns", "value": "a.example.com"},
                        "challenges": [{"type": "dns-01", "url": format!("{CA}/chall/2"), "token": "tok-2"}, ch],
                    }))
                }
                "/chall/1" => {
                    assert_eq!(payload, json!({}), "el aviso del challenge lleva {{}}");
                    st.triggered = true;
                    with(200, h(&[]), json!({"type": "http-01", "status": "processing"}))
                }
                "/finalize/1" => {
                    assert!(payload["csr"].as_str().unwrap().len() > 100);
                    st.finalized = true;
                    with(200, h(&[]), order_body(&st))
                }
                "/cert/1" => with(200, h(&[]), Value::Null).with_body(
                    "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n",
                ),
                other => panic!("ruta no simulada: {other}"),
            })
        }
    }

    trait WithBody {
        fn with_body(self, b: &str) -> Self;
    }
    impl WithBody for HttpResponse {
        fn with_body(mut self, b: &str) -> Self {
            self.body = b.as_bytes().to_vec();
            self
        }
    }

    fn client<'a>(
        ca: &'a FakeCa,
        events: &'a RefCell<Vec<Event>>,
        sleeps: &'a RefCell<Vec<Duration>>,
    ) -> AcmeClient<'a, &'a FakeCa> {
        AcmeClient::connect(ca, &format!("{CA}/dir"), AccountKey::generate())
            .unwrap()
            .on_event(move |e| events.borrow_mut().push(e.clone()))
            .with_sleeper(move |d| sleeps.borrow_mut().push(d))
    }

    #[test]
    fn flujo_completo_con_esperas_y_retry_after() {
        let ca = FakeCa::default();
        ca.state.borrow_mut().authz_polls_pending = 2;
        ca.state.borrow_mut().order_polls_processing = 1;
        let events = RefCell::new(vec![]);
        let sleeps = RefCell::new(vec![]);
        let mut solver = MemorySolver::default();
        let issued = client(&ca, &events, &sleeps)
            .issue(&["a.example.com".into()], &mut solver)
            .unwrap();

        assert_eq!(issued.chain_pem.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(issued.key_pem.contains("PRIVATE KEY"));
        assert_eq!(issued.order_url, format!("{CA}/order/1"));
        assert_eq!(solver.presented, vec!["a.example.com"]);
        assert_eq!(
            solver.cleaned,
            vec!["a.example.com"],
            "el token se retira al terminar"
        );
        // Dos esperas de la autorización (Retry-After 2 s) y una de la orden (1 s).
        assert_eq!(
            *sleeps.borrow(),
            vec![
                Duration::from_secs(2),
                Duration::from_secs(2),
                Duration::from_secs(1)
            ]
        );
        let ev = events.borrow();
        assert!(matches!(ev[0], Event::Directory { .. }));
        assert!(matches!(ev[1], Event::Account { created: true, .. }));
        assert!(ev.iter().any(|e| matches!(e, Event::ChallengePublished { path, .. } if path == "/.well-known/acme-challenge/tok-1")));
        assert!(matches!(
            ev.last().unwrap(),
            Event::CertificateDownloaded { chain_len: 2, .. }
        ));
        assert_eq!(
            ca.state.borrow().last_kid_header,
            Some(true),
            "después del alta se firma con kid"
        );
    }

    #[test]
    fn challenge_invalido_da_error_con_el_detalle_de_la_ca_y_retira_el_token() {
        let ca = FakeCa::default();
        ca.state.borrow_mut().challenge_fails = true;
        let events = RefCell::new(vec![]);
        let sleeps = RefCell::new(vec![]);
        let mut solver = MemorySolver::default();
        let err = client(&ca, &events, &sleeps)
            .issue(&["a.example.com".into()], &mut solver)
            .unwrap_err();
        match err {
            AcmeError::ChallengeFailed { domain, problem } => {
                assert_eq!(domain, "a.example.com");
                assert_eq!(problem.short_kind(), "unauthorized");
                assert!(problem.detail.contains("did not match"));
            }
            e => panic!("error inesperado: {e}"),
        }
        assert_eq!(solver.cleaned, vec!["a.example.com"]);
    }

    #[test]
    fn bad_nonce_se_reintenta_y_se_informa() {
        let ca = FakeCa::default();
        ca.state.borrow_mut().bad_nonce_once = true;
        let events = RefCell::new(vec![]);
        let sleeps = RefCell::new(vec![]);
        let mut c = client(&ca, &events, &sleeps);
        c.account().unwrap();
        assert_eq!(c.bad_nonce_retries(), 1);
        assert!(
            events
                .borrow()
                .iter()
                .any(|e| matches!(e, Event::NonceRetry { attempt: 1, .. }))
        );
    }

    #[test]
    fn cuenta_existente_y_reuso_del_kid() {
        let ca = FakeCa::default();
        ca.state.borrow_mut().account_exists = true;
        let events = RefCell::new(vec![]);
        let sleeps = RefCell::new(vec![]);
        let mut c = client(&ca, &events, &sleeps);
        assert_eq!(c.account().unwrap(), format!("{CA}/acct/7"));
        c.account().unwrap();
        let acct_posts = ca
            .state
            .borrow()
            .requests
            .iter()
            .filter(|(_, u)| u.ends_with("/acct"))
            .count();
        assert_eq!(acct_posts, 1, "la segunda vez usa el kid guardado");
        assert!(matches!(
            events.borrow()[1],
            Event::Account { created: false, .. }
        ));
    }

    #[test]
    fn se_rinde_tras_el_maximo_de_consultas() {
        let ca = FakeCa::default();
        ca.state.borrow_mut().authz_polls_pending = 100;
        let events = RefCell::new(vec![]);
        let sleeps = RefCell::new(vec![]);
        let mut solver = MemorySolver::default();
        let err = client(&ca, &events, &sleeps)
            .with_poll_policy(PollPolicy {
                attempts: 3,
                default_wait: Duration::ZERO,
                max_wait: Duration::from_millis(1),
            })
            .issue(&["a.example.com".into()], &mut solver)
            .unwrap_err();
        assert!(
            matches!(err, AcmeError::Timeout { attempts: 3, .. }),
            "{err}"
        );
        assert_eq!(
            *sleeps.borrow(),
            vec![Duration::from_millis(1); 3],
            "max_wait recorta el Retry-After"
        );
        assert_eq!(solver.cleaned.len(), 1);
    }

    #[test]
    fn el_perfil_se_pide_solo_si_la_ca_lo_anuncia() {
        let events = RefCell::new(vec![]);
        let sleeps = RefCell::new(vec![]);

        let ca = FakeCa::default();
        client(&ca, &events, &sleeps)
            .issue(&["a.example.com".into()], &mut MemorySolver::default())
            .unwrap();
        assert_eq!(
            ca.state.borrow().order_profile,
            None,
            "sin perfiles en el directorio, no se manda el campo"
        );

        let ca = FakeCa::default();
        ca.state.borrow_mut().advertise_profiles = true;
        client(&ca, &events, &sleeps)
            .issue(&["a.example.com".into()], &mut MemorySolver::default())
            .unwrap();
        assert_eq!(ca.state.borrow().order_profile, Some(json!("default")));

        let ca = FakeCa::default();
        ca.state.borrow_mut().advertise_profiles = true;
        client(&ca, &events, &sleeps)
            .with_profile(Some("inexistente"))
            .issue(&["a.example.com".into()], &mut MemorySolver::default())
            .unwrap();
        assert_eq!(
            ca.state.borrow().order_profile,
            None,
            "un perfil que la CA no ofrece no se pide"
        );
        assert!(
            events.borrow().iter().any(
                |e| matches!(e, Event::OrderCreated { profile: Some(p), .. } if p == "default")
            )
        );
    }

    #[test]
    fn errores_de_entrada_y_de_solver() {
        let ca = FakeCa::default();
        let events = RefCell::new(vec![]);
        let sleeps = RefCell::new(vec![]);
        let mut solver = MemorySolver {
            fail_with: Some("challtestsrv caído".into()),
            ..Default::default()
        };
        let mut c = client(&ca, &events, &sleeps);
        assert!(c.issue(&[], &mut solver).is_err());
        let err = c.issue(&["a.example.com".into()], &mut solver).unwrap_err();
        assert!(err.to_string().contains("challtestsrv caído"));
    }
}
