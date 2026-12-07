//! Cliente ACME (RFC 8555): tipos comunes, errores y eventos de progreso.

pub mod challenge;
pub mod client;
pub mod crypto;
pub mod http;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Documento de problema RFC 7807 que devuelve la CA cuando algo sale mal.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct Problem {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subproblems: Vec<Value>,
}

impl Problem {
    /// `urn:ietf:params:acme:error:badNonce` → `badNonce`.
    pub fn short_kind(&self) -> &str {
        self.kind.rsplit(':').next().unwrap_or(&self.kind)
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.short_kind(), self.detail)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AcmeError {
    #[error("error de red con {url}: {detail}")]
    Http { url: String, detail: String },
    #[error("la CA respondió {status} en {url}: {problem}")]
    Problem {
        url: String,
        status: u16,
        problem: Problem,
    },
    #[error("respuesta inesperada de la CA: {0}")]
    Protocol(String),
    #[error("criptografía: {0}")]
    Crypto(String),
    #[error("el challenge de {domain} no pasó: {problem}")]
    ChallengeFailed { domain: String, problem: Problem },
    #[error("la orden quedó inválida: {0}")]
    OrderInvalid(Problem),
    #[error("{what}: sin respuesta definitiva tras {attempts} consultas")]
    Timeout { what: String, attempts: u32 },
    #[error("challtestsrv: {0}")]
    Solver(String),
}

/// Cada paso del protocolo, para mostrarlo en la terminal o mandarlo a la demo web.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Directory {
        url: String,
    },
    Account {
        kid: String,
        created: bool,
    },
    OrderCreated {
        url: String,
        domains: Vec<String>,
        profile: Option<String>,
    },
    ChallengePublished {
        domain: String,
        token: String,
        path: String,
    },
    ChallengeTriggered {
        domain: String,
        url: String,
    },
    Polling {
        what: String,
        status: String,
        attempt: u32,
        wait_ms: u64,
    },
    AuthorizationValid {
        domain: String,
    },
    Finalized {
        csr_bytes: usize,
    },
    CertificateDownloaded {
        url: String,
        pem_bytes: usize,
        chain_len: usize,
    },
    NonceRetry {
        url: String,
        attempt: u32,
    },
}
