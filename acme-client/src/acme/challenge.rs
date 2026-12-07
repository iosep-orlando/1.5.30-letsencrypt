//! Challenge HTTP-01 (RFC 8555 §8.3).
//!
//! Para probar que controlás `dominio`, servís la key authorization en
//! `http://dominio/.well-known/acme-challenge/<token>` (puerto 80; Pebble usa el 5002).
//! La CA lo descarga y compara byte a byte.

use std::collections::HashMap;

use super::AcmeError;
use crate::challtestsrv::Api;

/// Ruta que la CA va a consultar para un token.
pub fn http01_path(token: &str) -> String {
    format!("/.well-known/acme-challenge/{token}")
}

/// Quien publica (y después retira) la respuesta al challenge.
pub trait Http01Solver {
    fn present(
        &mut self,
        domain: &str,
        token: &str,
        key_authorization: &str,
    ) -> Result<(), AcmeError>;
    fn cleanup(&mut self, domain: &str, token: &str) -> Result<(), AcmeError>;
}

/// Publica los tokens en pebble-challtestsrv, que hace de servidor web
/// (y de DNS) de todos los dominios de prueba.
pub struct ChalltestsrvSolver {
    api: Api,
}

impl ChalltestsrvSolver {
    pub fn new(api: Api) -> Self {
        Self { api }
    }
}

impl Http01Solver for ChalltestsrvSolver {
    fn present(
        &mut self,
        _domain: &str,
        token: &str,
        key_authorization: &str,
    ) -> Result<(), AcmeError> {
        self.api.add_http01(token, key_authorization)
    }

    fn cleanup(&mut self, _domain: &str, token: &str) -> Result<(), AcmeError> {
        self.api.del_http01(token)
    }
}

/// Solver en memoria: lo usan los tests y sirve para inspeccionar qué se publicó.
#[derive(Default)]
pub struct MemorySolver {
    pub published: HashMap<String, String>,
    pub presented: Vec<String>,
    pub cleaned: Vec<String>,
    /// Si está puesto, `present` falla (para probar el camino de error).
    pub fail_with: Option<String>,
}

impl Http01Solver for MemorySolver {
    fn present(
        &mut self,
        domain: &str,
        token: &str,
        key_authorization: &str,
    ) -> Result<(), AcmeError> {
        if let Some(msg) = &self.fail_with {
            return Err(AcmeError::Solver(msg.clone()));
        }
        self.presented.push(domain.to_string());
        self.published
            .insert(http01_path(token), key_authorization.to_string());
        Ok(())
    }

    fn cleanup(&mut self, domain: &str, token: &str) -> Result<(), AcmeError> {
        self.cleaned.push(domain.to_string());
        self.published.remove(&http01_path(token));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruta_bien_conocida() {
        assert_eq!(http01_path("abc_-1"), "/.well-known/acme-challenge/abc_-1");
    }

    #[test]
    fn memoria_publica_y_retira() {
        let mut s = MemorySolver::default();
        s.present("a.example.com", "t1", "t1.thumb").unwrap();
        assert_eq!(s.published[&http01_path("t1")], "t1.thumb");
        s.cleanup("a.example.com", "t1").unwrap();
        assert!(s.published.is_empty());
        s.fail_with = Some("caído".into());
        assert!(s.present("b", "t2", "x").is_err());
    }
}
