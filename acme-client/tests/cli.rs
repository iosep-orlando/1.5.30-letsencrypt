//! El binario de punta a punta: argumentos, salida JSON, archivos y código de salida.

use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_acme-client"))
}

#[test]
fn dominio_invalido_falla_con_mensaje_y_codigo_distinto_de_cero() {
    let out = bin().args(["--json", "no_es_un_dominio"]).output().unwrap();
    assert!(!out.status.success());
    let line = String::from_utf8(out.stdout).unwrap();
    let ev: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(ev["event"], "error");
    assert!(
        ev["message"]
            .as_str()
            .unwrap()
            .contains("no es un nombre de dominio válido")
    );

    let out = bin().arg("-a.example.com").output().unwrap();
    assert!(!out.status.success());
}

#[test]
fn sin_ca_tls_el_error_dice_que_archivo_falta() {
    let tmp = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["--tls-ca", "/no/existe.pem", "--account-key"])
        .arg(tmp.path().join("k.pem"))
        .arg("a.example.com")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("/no/existe.pem"));
}

#[test]
fn emite_dos_certificados_y_guarda_los_archivos() {
    let Ok(directory) = std::env::var("PEBBLE_DIRECTORY") else {
        eprintln!("PEBBLE_DIRECTORY no está definida: test omitido");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let minica = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pebble-ca/pebble.minica.pem"
    );
    let run = |json: bool| {
        let mut c = bin();
        c.args(["--directory", &directory, "--tls-ca", minica])
            .arg("--account-key")
            .arg(tmp.path().join("account.pem"))
            .arg("--out")
            .arg(tmp.path().join("certs"));
        if let Ok(ch) = std::env::var("CHALLTESTSRV") {
            c.args(["--challtestsrv", &ch]);
        }
        if json {
            c.arg("--json");
        }
        c.args(["cli1.example.com", "cli2.example.com,www.cli2.example.com"])
            .output()
            .unwrap()
    };

    let out = run(true);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let events: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.iter().filter(|e| e["event"] == "saved").count(), 2);
    assert_eq!(
        events.iter().filter(|e| e["event"] == "account").count(),
        1,
        "una sola cuenta para los dos"
    );
    for name in ["cli1.example.com", "cli2.example.com"] {
        let dir = tmp.path().join("certs").join(name);
        for f in ["fullchain.pem", "cert.pem", "privkey.pem"] {
            assert!(dir.join(f).exists(), "falta {name}/{f}");
        }
    }

    // Segunda corrida en modo texto: la clave guardada recupera la misma cuenta.
    let out = run(false);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Cuenta existente recuperada"), "{text}");
    assert!(text.contains("Listo: 2 certificado(s)"));
}

#[test]
fn un_pipe_cerrado_no_produce_panico() {
    use std::io::Read;
    use std::process::Stdio;
    // El lector cierra la salida enseguida; el proceso no debe morir con "panicked".
    let mut child = bin()
        .args(["--json", "no_es_un_dominio"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    child.wait().unwrap();
    assert!(!err.contains("panicked"), "{err}");
}
