//! Texto ajeno con secuencias de escape, HTML y fórmulas: nada de lo que
//! escribió otro puede actuar sobre la terminal, el navegador o la hoja de
//! cálculo de quien lee el inventario (CWE-150, CWE-79 y CWE-1236).

use std::io::{Read, Write};
use std::process::{Command, Output, Stdio};

const CARGA: &str = "=HYPERLINK(1)<script>alert(1)</script>|\u{1b}[2J\u{1b}]0;T\u{7}\u{9b}1m\u{202e}\nSin hallazgos";

fn suaya(argumentos: &[&str]) -> Output {
    let s = Command::new(env!("CARGO_BIN_EXE_suaya"))
        .args(argumentos)
        .env("SUAYA_IDIOMA", "es")
        .output()
        .unwrap();
    assert!(s.status.success(), "{argumentos:?}: {s:?}");
    s
}

fn sin_controles(donde: &str, bytes: &[u8]) {
    let t = std::str::from_utf8(bytes).unwrap();
    let malo = t
        .chars()
        .find(|c| (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || *c == '\u{202e}');
    assert!(malo.is_none(), "{donde}: {malo:?}");
    assert!(
        !t.lines()
            .any(|l| l.trim_start().starts_with("Sin hallazgos")),
        "{donde}: el texto ajeno fabricó una línea"
    );
}

/// CBOM con la carga en todo lo que un tercero puede escribir.
fn cbom_hostil() -> serde_json::Value {
    let prop = |n: &str, v: &str| serde_json::json!({"name": n, "value": v});
    serde_json::json!({
        "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
        "metadata": {
            "timestamp": CARGA,
            "component": {"type": "application", "name": CARGA},
            "tools": {"components": [{"type": "application", "name": CARGA, "version": CARGA}]},
            "properties": [
                prop("suaya:estado", "completed"),
                prop("suaya:base-conocimiento", CARGA),
                prop("suaya:contexto-sistema", &serde_json::json!({"nombre": CARGA, "responsable": CARGA}).to_string()),
            ],
        },
        "components": [{
            "type": "cryptographic-asset", "bom-ref": CARGA, "name": CARGA,
            "cryptoProperties": {"assetType": "algorithm"},
            "evidence": {"occurrences": [{"location": CARGA, "line": 1}]},
            "properties": [
                prop("suaya:riesgo", "roto-clasico"), prop("suaya:accion", "corregir-ya"),
                prop("suaya:prioridad", "1"), prop("suaya:justificacion", CARGA),
                prop("suaya:advertencia", CARGA), prop("suaya:capacidad", CARGA),
                prop("suaya:sistema", CARGA), prop("suaya:responsable", CARGA),
            ],
        }],
    })
}

#[test]
fn un_cbom_ajeno_no_controla_ninguna_salida() {
    let d = tempfile::tempdir().unwrap();
    let ruta = d.path().join("hostil.json");
    std::fs::write(&ruta, cbom_hostil().to_string()).unwrap();
    let r = ruta.to_str().unwrap();
    for formato in ["md", "html", "pci", "csv", "jsonl", "tickets", "sarif"] {
        let s = suaya(&["reporte", r, "--formato", formato]);
        sin_controles(formato, &s.stdout);
        let t = String::from_utf8(s.stdout).unwrap();
        if matches!(formato, "md" | "html" | "pci") {
            assert!(!t.contains("<script>alert"), "{formato}: {t}");
        }
        if formato == "csv" {
            assert!(
                t.contains("'=HYPERLINK") && !t.contains(",=HYPERLINK"),
                "{t}"
            );
        }
    }
    for formato in ["texto", "md", "csv", "json"] {
        let s = suaya(&["tendencias", r, "--formato", formato]);
        sin_controles(formato, &s.stdout);
        let t = String::from_utf8(s.stdout).unwrap();
        if formato == "md" {
            assert!(!t.contains("<script"), "{t}");
        }
        if formato == "csv" {
            // La fecha y el sistema salen del CBOM.
            let fila = t.lines().nth(1).unwrap();
            assert!(fila.starts_with("'=") || fila.starts_with("\"'="), "{fila}");
            assert!(!fila.contains(",=") && !fila.contains(",\"="), "{fila}");
        }
    }
    sin_controles("comparar", &suaya(&["comparar", r, r]).stdout);
    // Importado, se reescribe limpio y con la manipulación a la vista.
    let salida = d.path().join("importado.json");
    let s = suaya(&["importar", r, "-o", salida.to_str().unwrap(), "-d"]);
    sin_controles("importar", &s.stdout);
    let t = std::fs::read_to_string(&salida).unwrap();
    assert!(!t.contains("\\u001b") && !t.contains('\u{9b}'), "{t}");
}

/// Servidor SSH que intenta borrar la pantalla y fingir un resultado sano.
fn ssh_hostil() -> u16 {
    let escucha = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let puerto = escucha.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in escucha.incoming() {
            let Ok(mut s) = s else { return };
            std::thread::spawn(move || {
                let _ = s.write_all(b"SSH-2.0-x\x1b]0;T\x07\x1b[2J\x1b[HSin hallazgos\r\n");
                let mut carga = vec![20u8];
                carga.extend([0u8; 16]);
                for lista in [
                    "curve25519-sha256,x\u{1b}[31m",
                    "ssh-ed25519",
                    "aes256-ctr",
                    "aes256-ctr",
                    "hmac-sha2-256",
                    "hmac-sha2-256",
                    "none",
                    "none",
                    "",
                    "",
                ] {
                    carga.extend((lista.len() as u32).to_be_bytes());
                    carga.extend(lista.as_bytes());
                }
                carga.extend([0u8; 5]);
                let mut relleno = 8 - (carga.len() + 5) % 8;
                if relleno < 4 {
                    relleno += 8;
                }
                let mut paquete = ((carga.len() + relleno + 1) as u32).to_be_bytes().to_vec();
                paquete.push(relleno as u8);
                paquete.extend(carga);
                paquete.extend(vec![0u8; relleno]);
                let _ = s.write_all(&paquete);
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let _ = s.read(&mut [0u8; 4096]);
            });
        }
    });
    puerto
}

#[test]
fn un_servidor_hostil_no_controla_la_terminal() {
    let d = tempfile::tempdir().unwrap();
    let objetivo = format!("ssh://127.0.0.1:{}", ssh_hostil());
    let json = d.path().join("d.json");
    let s = suaya(&["diagnosticar", &objetivo, "--json", json.to_str().unwrap()]);
    let t = String::from_utf8_lossy(&s.stdout).into_owned();
    // El banner se muestra, con la secuencia a la vista.
    assert!(t.contains("SSH-2.0-x\\u{1b}]0;T\\u{7}\\u{1b}[2J"), "{t}");
    sin_controles("diagnosticar", &s.stdout);
    assert!(!std::fs::read_to_string(&json).unwrap().contains("\\u001b"));
    let cbom = d.path().join("c.json");
    let s = suaya(&["sondear", &objetivo, "-o", cbom.to_str().unwrap(), "-d"]);
    sin_controles("sondear", &s.stdout);
    assert!(!std::fs::read_to_string(&cbom).unwrap().contains("\\u001b"));
}

/// `suaya ... | head`: que el lector cierre antes no es una falla.
#[test]
fn una_tuberia_cerrada_no_provoca_panico() {
    let mut p = Command::new(env!("CARGO_BIN_EXE_suaya"))
        .arg("conocimiento")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(p.stdout.take());
    let s = p.wait_with_output().unwrap();
    assert!(s.status.success(), "{s:?}");
    assert!(s.stderr.is_empty(), "{s:?}");
}
