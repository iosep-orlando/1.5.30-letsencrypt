//! Integración contra un Pebble real (y su challtestsrv).
//!
//! Se activa con la variable `PEBBLE_DIRECTORY` (p. ej. `https://localhost:14000/dir`);
//! sin ella los tests terminan sin hacer nada, para que `cargo test` funcione sin Docker.
//! Variables opcionales: `PEBBLE_MGMT` (https://localhost:15000) y `CHALLTESTSRV`
//! (http://localhost:8055).

use std::env;

use acme_client::acme::challenge::{ChalltestsrvSolver, Http01Solver};
use acme_client::acme::client::AcmeClient;
use acme_client::acme::crypto::AccountKey;
use acme_client::acme::http::ReqwestTransport;
use acme_client::acme::{AcmeError, Event};
use acme_client::challtestsrv::Api;
use x509_parser::pem::Pem;
use x509_parser::prelude::*;

const MINICA: &[u8] = include_bytes!("../../pebble-ca/pebble.minica.pem");

struct Env {
    directory: String,
    mgmt: String,
    challtestsrv: String,
}

fn pebble() -> Option<Env> {
    let directory = env::var("PEBBLE_DIRECTORY").ok()?;
    Some(Env {
        directory,
        mgmt: env::var("PEBBLE_MGMT").unwrap_or_else(|_| "https://localhost:15000".into()),
        challtestsrv: env::var("CHALLTESTSRV").unwrap_or_else(|_| "http://localhost:8055".into()),
    })
}

fn pems(text: &[u8]) -> Vec<Vec<u8>> {
    Pem::iter_from_buffer(text)
        .map(|p| p.expect("PEM válido").contents)
        .collect()
}

fn get_root(mgmt: &str) -> Vec<u8> {
    let cert = reqwest::Certificate::from_pem(MINICA).unwrap();
    let client = reqwest::blocking::Client::builder()
        .add_root_certificate(cert)
        .build()
        .unwrap();
    client
        .get(format!("{mgmt}/roots/0"))
        .send()
        .unwrap()
        .bytes()
        .unwrap()
        .to_vec()
}

#[test]
fn emite_multi_san_y_la_cadena_valida_hasta_la_raiz() {
    let Some(env) = pebble() else {
        eprintln!("PEBBLE_DIRECTORY no está definida: test de integración omitido");
        return;
    };
    let transport = ReqwestTransport::new(Some(MINICA)).unwrap();
    let mut solver = ChalltestsrvSolver::new(Api::new(&env.challtestsrv).unwrap());
    let mut events = Vec::new();
    let domains = vec![
        "integracion.example.com".to_string(),
        "www.integracion.example.com".to_string(),
    ];
    let issued = {
        let mut client = AcmeClient::connect(transport, &env.directory, AccountKey::generate())
            .unwrap()
            .on_event(|e| events.push(e.clone()));
        client
            .issue(&domains, &mut solver)
            .expect("emisión contra Pebble")
    };
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Account { created: true, .. }))
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::AuthorizationValid { .. }))
            .count(),
        2
    );

    // Cadena: hoja ← intermedio ← raíz, verificando cada firma.
    let chain = pems(issued.chain_pem.as_bytes());
    assert!(chain.len() >= 2, "hoja + intermedio");
    let root_der = pems(&get_root(&env.mgmt)).remove(0);
    let (_, leaf) = X509Certificate::from_der(&chain[0]).unwrap();
    let (_, inter) = X509Certificate::from_der(&chain[1]).unwrap();
    let (_, root) = X509Certificate::from_der(&root_der).unwrap();
    leaf.verify_signature(Some(inter.public_key()))
        .expect("la hoja la firmó el intermedio");
    inter
        .verify_signature(Some(root.public_key()))
        .expect("el intermedio lo firmó la raíz");
    assert!(leaf.validity().is_valid());

    let san = leaf
        .subject_alternative_name()
        .unwrap()
        .expect("tiene SAN")
        .value;
    let names: Vec<String> = san
        .general_names
        .iter()
        .filter_map(|n| {
            if let GeneralName::DNSName(d) = n {
                Some(d.to_string())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(names, domains);

    // La clave privada guardada corresponde al certificado.
    let key = rcgen::KeyPair::from_pem(&issued.key_pem).unwrap();
    assert_eq!(
        key.public_key_raw(),
        leaf.public_key().subject_public_key.data.as_ref()
    );
}

/// Publica una key authorization equivocada: Pebble descarga el token, no coincide
/// y la autorización queda `invalid` con un problema `unauthorized`.
struct WrongAnswer(ChalltestsrvSolver);

impl Http01Solver for WrongAnswer {
    fn present(&mut self, domain: &str, token: &str, _ka: &str) -> Result<(), AcmeError> {
        self.0
            .present(domain, token, "esto-no-es-la-key-authorization")
    }
    fn cleanup(&mut self, domain: &str, token: &str) -> Result<(), AcmeError> {
        self.0.cleanup(domain, token)
    }
}

#[test]
fn una_respuesta_equivocada_al_challenge_es_rechazada_por_la_ca() {
    let Some(env) = pebble() else {
        eprintln!("PEBBLE_DIRECTORY no está definida: test de integración omitido");
        return;
    };
    let transport = ReqwestTransport::new(Some(MINICA)).unwrap();
    let mut solver = WrongAnswer(ChalltestsrvSolver::new(
        Api::new(&env.challtestsrv).unwrap(),
    ));
    let mut client =
        AcmeClient::connect(transport, &env.directory, AccountKey::generate()).unwrap();
    match client.issue(&["rechazado.example.com".into()], &mut solver) {
        Err(AcmeError::ChallengeFailed { domain, problem }) => {
            assert_eq!(domain, "rechazado.example.com");
            assert_eq!(problem.short_kind(), "unauthorized", "{problem}");
        }
        other => panic!("se esperaba ChallengeFailed, llegó {other:?}"),
    }
}
