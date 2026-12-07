//! Criptografía de ACME: clave de cuenta ECDSA P-256, JWK, thumbprint, JWS y CSR.
//!
//! La firma JWS (RFC 7515) se arma a mano: es el corazón del protocolo y
//! conviene ver cada byte. El CSR (PKCS#10, DER/ASN.1) lo genera `rcgen`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rand_core::OsRng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::AcmeError;

/// Base64url sin relleno, la codificación de todo JOSE (RFC 7515 §2).
pub fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// La clave con la que la cuenta firma cada petición.
pub struct AccountKey {
    signing: SigningKey,
}

impl AccountKey {
    /// Clave nueva a partir del generador aleatorio del sistema operativo.
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::random(&mut OsRng),
        }
    }

    /// Carga una clave PKCS#8 en PEM (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pem(pem: &str) -> Result<Self, AcmeError> {
        let signing = SigningKey::from_pkcs8_pem(pem)
            .map_err(|e| AcmeError::Crypto(format!("clave de cuenta inválida: {e}")))?;
        Ok(Self { signing })
    }

    pub fn to_pem(&self) -> Result<String, AcmeError> {
        self.signing
            .to_pkcs8_pem(LineEnding::LF)
            .map(|z| z.to_string())
            .map_err(|e| AcmeError::Crypto(format!("no se pudo serializar la clave: {e}")))
    }

    /// Clave pública en formato JWK (RFC 7517). Las coordenadas x e y son de 32 bytes.
    pub fn jwk(&self) -> Value {
        let point = self.signing.verifying_key().to_encoded_point(false);
        let x = point.x().expect("punto sin comprimir");
        let y = point.y().expect("punto sin comprimir");
        json!({ "crv": "P-256", "kty": "EC", "x": b64url(x), "y": b64url(y) })
    }

    /// Thumbprint RFC 7638: SHA-256 del JWK con solo los campos obligatorios,
    /// en orden lexicográfico y sin espacios. Identifica la cuenta en los challenges.
    pub fn thumbprint(&self) -> String {
        let jwk = self.jwk();
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            jwk["x"].as_str().unwrap_or_default(),
            jwk["y"].as_str().unwrap_or_default()
        );
        b64url(&Sha256::digest(canonical.as_bytes()))
    }

    /// Key authorization (RFC 8555 §8.1): lo que se publica para el challenge.
    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint())
    }

    /// Firma una petición ACME como JWS en serialización JSON aplanada.
    ///
    /// - Sin `kid` (alta de cuenta) el header lleva la clave pública (`jwk`).
    /// - Con `kid` (todo lo demás) lleva la URL de la cuenta.
    /// - `payload = None` es un POST-as-GET: payload vacío, no `{}` (RFC 8555 §6.3).
    pub fn sign(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: Option<&Value>,
    ) -> Value {
        let mut protected = json!({ "alg": "ES256", "nonce": nonce, "url": url });
        match kid {
            Some(kid) => protected["kid"] = json!(kid),
            None => protected["jwk"] = self.jwk(),
        }
        let protected_b64 = b64url(protected.to_string().as_bytes());
        let payload_b64 = match payload {
            Some(p) => b64url(p.to_string().as_bytes()),
            None => String::new(),
        };
        let signing_input = format!("{protected_b64}.{payload_b64}");
        // ES256 = ECDSA P-256 con SHA-256; JWS exige r||s de 32 bytes cada uno, no DER.
        let signature: Signature = self.signing.sign(signing_input.as_bytes());
        json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": b64url(&signature.to_bytes()),
        })
    }

    #[cfg(test)]
    pub(crate) fn verifying_key(&self) -> p256::ecdsa::VerifyingKey {
        *self.signing.verifying_key()
    }
}

/// Clave privada del certificado y su CSR, listos para `finalize`.
pub struct CertRequest {
    pub key_pem: String,
    pub csr_der: Vec<u8>,
}

/// Genera una clave P-256 nueva para el certificado y un CSR con todos los dominios
/// como SAN. El primero va también como CN, por compatibilidad con clientes viejos.
pub fn certificate_request(domains: &[String]) -> Result<CertRequest, AcmeError> {
    let first = domains
        .first()
        .ok_or_else(|| AcmeError::Protocol("un certificado necesita al menos un dominio".into()))?;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| {
        AcmeError::Crypto(format!("no se pudo generar la clave del certificado: {e}"))
    })?;
    let mut params = rcgen::CertificateParams::new(domains.to_vec())
        .map_err(|e| AcmeError::Crypto(format!("dominio inválido para el CSR: {e}")))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, first.as_str());
    let csr = params
        .serialize_request(&key)
        .map_err(|e| AcmeError::Crypto(format!("no se pudo firmar el CSR: {e}")))?;
    Ok(CertRequest {
        key_pem: key.serialize_pem(),
        csr_der: csr.der().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::signature::Verifier;

    fn decode(s: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(s).expect("base64url válido")
    }

    #[test]
    fn b64url_sin_relleno_y_alfabeto_url() {
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn jwk_tiene_coordenadas_de_32_bytes() {
        let k = AccountKey::generate();
        let jwk = k.jwk();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(decode(jwk["x"].as_str().unwrap()).len(), 32);
        assert_eq!(decode(jwk["y"].as_str().unwrap()).len(), 32);
    }

    #[test]
    fn la_clave_sobrevive_a_pem() {
        let k = AccountKey::generate();
        let again = AccountKey::from_pem(&k.to_pem().unwrap()).unwrap();
        assert_eq!(k.jwk(), again.jwk());
        assert!(AccountKey::from_pem("no es una clave").is_err());
    }

    #[test]
    fn thumbprint_vector_conocido() {
        // Clave fija generada con OpenSSL; el valor esperado se calculó aparte con
        // las coordenadas de `openssl pkey -pubout`, el JSON canónico armado a mano y
        // `openssl dgst -sha256 -binary | basenc --base64url`.
        let pem = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgoGMBGtk7Da18cXwI\n\
lTKTvbRKjX/4zHDjiKoWXUE2sQ2hRANCAATq4mUtqjENINH5b/L+XcNNlXFL7i+l\n\
Tas908KTIcdtqOSFEvULBPFAu8skyXouy9CESpk3ZDcFxnzHfiYNOApk\n\
-----END PRIVATE KEY-----\n";
        let k = AccountKey::from_pem(pem).unwrap();
        assert_eq!(k.thumbprint(), THUMBPRINT_ESPERADO);
        assert_eq!(
            k.key_authorization("tok"),
            format!("tok.{THUMBPRINT_ESPERADO}")
        );
    }

    const THUMBPRINT_ESPERADO: &str = "dxbOpdf75kDbfzGJAmowaH1YrgBYnpN2bxZ9-n3-P8k";

    #[test]
    fn jws_firma_verificable_con_jwk_en_alta_y_kid_despues() {
        let k = AccountKey::generate();
        let payload = json!({"termsOfServiceAgreed": true});
        let jws = k.sign("https://ca/new-acct", "n0nce", None, Some(&payload));

        let protected: Value =
            serde_json::from_slice(&decode(jws["protected"].as_str().unwrap())).unwrap();
        assert_eq!(protected["alg"], "ES256");
        assert_eq!(protected["nonce"], "n0nce");
        assert_eq!(protected["url"], "https://ca/new-acct");
        assert_eq!(protected["jwk"], k.jwk());
        assert!(protected.get("kid").is_none());

        let sig = decode(jws["signature"].as_str().unwrap());
        assert_eq!(sig.len(), 64, "ES256 es r||s, no DER");
        let input = format!(
            "{}.{}",
            jws["protected"].as_str().unwrap(),
            jws["payload"].as_str().unwrap()
        );
        let signature = Signature::from_slice(&sig).unwrap();
        k.verifying_key()
            .verify(input.as_bytes(), &signature)
            .expect("firma válida");

        let with_kid = k.sign("https://ca/order", "n2", Some("https://ca/acct/1"), None);
        let protected: Value =
            serde_json::from_slice(&decode(with_kid["protected"].as_str().unwrap())).unwrap();
        assert_eq!(protected["kid"], "https://ca/acct/1");
        assert!(protected.get("jwk").is_none());
        assert_eq!(with_kid["payload"], "", "POST-as-GET lleva payload vacío");
    }

    #[test]
    fn csr_con_todos_los_dominios_como_san() {
        use x509_parser::prelude::*;
        let domains = vec![
            "test3.example.com".to_string(),
            "www.test3.example.com".to_string(),
        ];
        let req = certificate_request(&domains).unwrap();
        assert!(req.key_pem.contains("BEGIN PRIVATE KEY"));
        let (_, csr) = X509CertificationRequest::from_der(&req.csr_der).unwrap();
        csr.verify_signature()
            .expect("el CSR está firmado por su clave");
        let cn = csr
            .certification_request_info
            .subject
            .iter_common_name()
            .next()
            .unwrap();
        assert_eq!(cn.as_str().unwrap(), "test3.example.com");
        let mut sans = Vec::new();
        for ext in csr.requested_extensions().unwrap() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext {
                for name in &san.general_names {
                    if let GeneralName::DNSName(d) = name {
                        sans.push(d.to_string());
                    }
                }
            }
        }
        assert_eq!(sans, domains);
        assert!(certificate_request(&[]).is_err());
    }
}
