//! Cliente de la API de administración de pebble-challtestsrv (puerto 8055).
//!
//! challtestsrv es a la vez el DNS y el servidor web de los dominios de prueba:
//! por esta API se le dice qué responder. No es parte de ACME, es la
//! infraestructura que en producción serían tu DNS y tu servidor web.

use std::time::Duration;

use serde_json::json;

use crate::acme::AcmeError;

pub struct Api {
    base: String,
    client: reqwest::blocking::Client,
}

impl Api {
    /// `base` es algo como `http://localhost:8055`.
    pub fn new(base: &str) -> Result<Self, AcmeError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| AcmeError::Solver(e.to_string()))?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            client,
        })
    }

    fn post(&self, path: &str, body: serde_json::Value) -> Result<(), AcmeError> {
        let url = format!("{}{path}", self.base);
        let resp = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .map_err(|e| AcmeError::Solver(format!("{url}: {e}")))?;
        if !resp.status().is_success() {
            return Err(AcmeError::Solver(format!(
                "{url} respondió {}",
                resp.status()
            )));
        }
        Ok(())
    }

    /// Publica `content` en `/.well-known/acme-challenge/<token>` (todos los dominios).
    pub fn add_http01(&self, token: &str, content: &str) -> Result<(), AcmeError> {
        self.post("/add-http01", json!({ "token": token, "content": content }))
    }

    pub fn del_http01(&self, token: &str) -> Result<(), AcmeError> {
        self.post("/del-http01", json!({ "token": token }))
    }

    /// Registro A para un host concreto (el resto usa `-defaultIPv4`).
    pub fn add_a(&self, host: &str, addresses: &[&str]) -> Result<(), AcmeError> {
        self.post(
            "/add-a",
            json!({ "host": fqdn(host), "addresses": addresses }),
        )
    }

    pub fn clear_a(&self, host: &str) -> Result<(), AcmeError> {
        self.post("/clear-a", json!({ "host": fqdn(host) }))
    }
}

/// challtestsrv guarda los nombres DNS con el punto final.
fn fqdn(host: &str) -> String {
    if host.ends_with('.') {
        host.to_string()
    } else {
        format!("{host}.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nombres_con_punto_final() {
        assert_eq!(fqdn("a.example.com"), "a.example.com.");
        assert_eq!(fqdn("a.example.com."), "a.example.com.");
    }

    #[test]
    fn sin_servidor_el_error_dice_la_url() {
        let api = Api::new("http://127.0.0.1:9/").unwrap();
        let err = api.add_http01("t", "c").unwrap_err().to_string();
        assert!(err.contains("http://127.0.0.1:9/add-http01"), "{err}");
    }
}
