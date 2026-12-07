//! Runner: emite un certificado por cada grupo de dominios contra Pebble.
//!
//! Por defecto, tres certificados: test1 y test2 (un dominio cada uno) y un
//! multi-SAN con test3 y www.test3. Ejecutar desde `acme-client/`:
//!
//! ```text
//! cargo run                                  # los tres de siempre
//! cargo run -- a.example.com b.example.com,c.example.com
//! cargo run -- --json test1.example.com      # un evento JSON por línea (demo web)
//! ```

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use serde_json::json;

use acme_client::acme::challenge::ChalltestsrvSolver;
use acme_client::acme::client::AcmeClient;
use acme_client::acme::crypto::AccountKey;
use acme_client::acme::http::ReqwestTransport;
use acme_client::acme::{AcmeError, Event};
use acme_client::challtestsrv::Api;

/// Como `println!`, pero sin pánico si quien lee la salida ya cerró el pipe
/// (por ejemplo `acme-client | head -3`): Rust ignora SIGPIPE y `println!`
/// convierte el error de escritura en un pánico.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

#[derive(Parser)]
#[command(
    version,
    about = "Cliente ACME (RFC 8555) para emitir certificados contra Pebble"
)]
struct Args {
    /// Grupos de dominios: cada argumento es un certificado; separá con comas para multi-SAN.
    #[arg(default_values_t = ["test1.example.com".to_string(), "test2.example.com".to_string(), "test3.example.com,www.test3.example.com".to_string()])]
    groups: Vec<String>,

    /// Directorio ACME de la CA.
    #[arg(long, default_value = "https://localhost:14000/dir")]
    directory: String,

    /// CA del certificado TLS de la API de Pebble (no es la CA que emite).
    #[arg(long, default_value = "../pebble-ca/pebble.minica.pem")]
    tls_ca: PathBuf,

    /// API de administración de pebble-challtestsrv.
    #[arg(long, default_value = "http://localhost:8055")]
    challtestsrv: String,

    /// Clave de la cuenta ACME; se crea si no existe.
    #[arg(long, default_value = "../pebble-ca/account-key.pem")]
    account_key: PathBuf,

    /// Carpeta donde se guardan los certificados (una subcarpeta por certificado).
    #[arg(long, default_value = "../certs")]
    out: PathBuf,

    /// Perfil de certificado (si la CA ofrece perfiles). En Pebble: default = 90 días, shortlived = 6 días.
    #[arg(long, default_value = "default")]
    profile: String,

    /// Un evento JSON por línea en vez de texto (lo usa la demo web).
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if args.json {
                say!("{}", json!({ "event": "error", "message": e.to_string() }));
            } else {
                eprintln!("\nerror: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<(), AcmeError> {
    let groups = parse_groups(&args.groups)?;
    let key = load_or_create_key(&args.account_key)?;
    let tls_ca = fs::read(&args.tls_ca).map_err(|e| io(&args.tls_ca, e))?;
    let transport = ReqwestTransport::new(Some(&tls_ca))?;
    let mut solver = ChalltestsrvSolver::new(Api::new(&args.challtestsrv)?);

    let json_mode = args.json;
    let mut step = 0;
    let mut client = AcmeClient::connect(transport, &args.directory, key)?
        .with_profile(Some(&args.profile))
        .on_event(move |e| {
            step += 1;
            if json_mode {
                say!("{}", serde_json::to_string(e).unwrap_or_default());
            } else {
                say!("{:>3}. {}", step, describe(e));
            }
        });

    for domains in &groups {
        if !json_mode {
            say!("\n== Certificado para {}", domains.join(", "));
        }
        let issued = client.issue(domains, &mut solver)?;
        let dir = save(
            &args.out,
            &issued.domains[0],
            &issued.chain_pem,
            &issued.key_pem,
        )?;
        if json_mode {
            say!(
                "{}",
                json!({ "event": "saved", "domains": domains, "dir": dir })
            );
        } else {
            say!("     guardado en {}", dir.display());
        }
    }
    if !json_mode {
        say!(
            "\nListo: {} certificado(s). Reintentos por nonce rechazado (badNonce): {}.",
            groups.len(),
            client.bad_nonce_retries()
        );
    }
    Ok(())
}

/// `"a.com,www.a.com"` → `["a.com", "www.a.com"]`, validando cada nombre.
fn parse_groups(raw: &[String]) -> Result<Vec<Vec<String>>, AcmeError> {
    raw.iter()
        .map(|g| {
            let names: Vec<String> = g
                .split(',')
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect();
            if names.is_empty() {
                return Err(AcmeError::Protocol(format!("grupo vacío: {g:?}")));
            }
            for n in &names {
                if !is_dns_name(n) {
                    return Err(AcmeError::Protocol(format!(
                        "{n:?} no es un nombre de dominio válido"
                    )));
                }
            }
            Ok(names)
        })
        .collect()
}

fn is_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn io(path: &Path, e: std::io::Error) -> AcmeError {
    AcmeError::Protocol(format!("{}: {e}", path.display()))
}

fn load_or_create_key(path: &Path) -> Result<AccountKey, AcmeError> {
    if path.exists() {
        return AccountKey::from_pem(&fs::read_to_string(path).map_err(|e| io(path, e))?);
    }
    let key = AccountKey::generate();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
    }
    write_private(path, &key.to_pem()?)?;
    Ok(key)
}

/// Escribe un archivo que solo puede leer su dueño (claves privadas).
fn write_private(path: &Path, contents: &str) -> Result<(), AcmeError> {
    fs::write(path, contents).map_err(|e| io(path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| io(path, e))?;
    }
    Ok(())
}

/// `certs/<dominio>/fullchain.pem` (hoja + intermedios), `cert.pem` (solo la hoja) y `privkey.pem`.
fn save(out: &Path, name: &str, chain: &str, key: &str) -> Result<PathBuf, AcmeError> {
    let dir = out.join(name);
    fs::create_dir_all(&dir).map_err(|e| io(&dir, e))?;
    let leaf_end = chain
        .find("-----END CERTIFICATE-----")
        .map(|i| i + "-----END CERTIFICATE-----\n".len());
    let leaf = leaf_end
        .map(|end| &chain[..end.min(chain.len())])
        .unwrap_or(chain);
    fs::write(dir.join("fullchain.pem"), chain).map_err(|e| io(&dir, e))?;
    fs::write(dir.join("cert.pem"), leaf).map_err(|e| io(&dir, e))?;
    write_private(&dir.join("privkey.pem"), key)?;
    Ok(dir)
}

fn describe(e: &Event) -> String {
    match e {
        Event::Directory { url } => format!("Directorio descubierto: {url}"),
        Event::Account { kid, created } => {
            format!(
                "Cuenta {}: {kid}",
                if *created {
                    "creada"
                } else {
                    "existente recuperada"
                }
            )
        }
        Event::OrderCreated {
            url,
            domains,
            profile,
        } => format!(
            "Orden creada para {}{}: {url}",
            domains.join(", "),
            profile
                .as_ref()
                .map(|p| format!(" (perfil {p})"))
                .unwrap_or_default()
        ),
        Event::ChallengePublished { domain, path, .. } => {
            format!("HTTP-01 de {domain}: token publicado en {path}")
        }
        Event::ChallengeTriggered { domain, .. } => {
            format!("Aviso a la CA: ya puede validar {domain}")
        }
        Event::Polling {
            what,
            status,
            attempt,
            wait_ms,
        } => {
            format!("  {what}: «{status}», consulta {attempt}, espero {wait_ms} ms")
        }
        Event::AuthorizationValid { domain } => format!("{domain} validado"),
        Event::Finalized { csr_bytes } => format!("CSR enviado ({csr_bytes} bytes DER)"),
        Event::CertificateDownloaded {
            pem_bytes,
            chain_len,
            ..
        } => {
            format!(
                "Certificado descargado: {chain_len} certificados en la cadena, {pem_bytes} bytes"
            )
        }
        Event::NonceRetry { attempt, .. } => {
            format!("  la CA rechazó el nonce (badNonce): reintento {attempt}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grupos_y_validacion_de_nombres() {
        let g = parse_groups(&[
            "A.example.com".into(),
            "b.example.com, www.b.example.com".into(),
        ])
        .unwrap();
        assert_eq!(
            g,
            vec![
                vec!["a.example.com"],
                vec!["b.example.com", "www.b.example.com"]
            ]
        );
        for bad in [
            "",
            "sin-punto",
            "-a.example.com",
            "a..com",
            "a_b.com",
            "a.com/x",
        ] {
            assert!(
                parse_groups(&[bad.into()]).is_err(),
                "{bad:?} debería ser inválido"
            );
        }
    }

    #[test]
    fn guarda_hoja_cadena_y_clave_privada() {
        let tmp = tempfile::tempdir().unwrap();
        let chain = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n";
        let dir = save(tmp.path(), "a.example.com", chain, "KEY").unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("fullchain.pem")).unwrap(),
            chain
        );
        let leaf = fs::read_to_string(dir.join("cert.pem")).unwrap();
        assert!(leaf.contains("AAA") && !leaf.contains("BBB"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("privkey.pem"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn la_clave_de_cuenta_se_crea_una_vez_y_se_reusa() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("sub/account-key.pem");
        let a = load_or_create_key(&path).unwrap();
        let b = load_or_create_key(&path).unwrap();
        assert_eq!(a.thumbprint(), b.thumbprint());
    }

    #[test]
    fn cada_evento_tiene_texto() {
        let ev = [
            Event::Directory { url: "u".into() },
            Event::Account {
                kid: "k".into(),
                created: true,
            },
            Event::Account {
                kid: "k".into(),
                created: false,
            },
            Event::OrderCreated {
                url: "u".into(),
                domains: vec!["a".into()],
                profile: Some("default".into()),
            },
            Event::OrderCreated {
                url: "u".into(),
                domains: vec!["a".into()],
                profile: None,
            },
            Event::ChallengePublished {
                domain: "a".into(),
                token: "t".into(),
                path: "/p".into(),
            },
            Event::ChallengeTriggered {
                domain: "a".into(),
                url: "u".into(),
            },
            Event::Polling {
                what: "orden".into(),
                status: "pending".into(),
                attempt: 1,
                wait_ms: 5,
            },
            Event::AuthorizationValid { domain: "a".into() },
            Event::Finalized { csr_bytes: 3 },
            Event::CertificateDownloaded {
                url: "u".into(),
                pem_bytes: 9,
                chain_len: 2,
            },
            Event::NonceRetry {
                url: "u".into(),
                attempt: 1,
            },
        ];
        for e in &ev {
            assert!(!describe(e).is_empty());
        }
    }
}
