//! Pruebas de extremo a extremo del binario `suaya`: órdenes, archivos que
//! produce y códigos de salida, que forman parte del contrato de estabilidad
//! (docs/estabilidad.md).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn suaya() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_suaya"));
    // El idioma del sistema también elige el idioma: las pruebas parten del
    // español predeterminado aunque la máquina esté en inglés.
    c.env_remove("SUAYA_IDIOMA")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .env_remove("SUAYA_CLAVE_FIRMA")
        .env("SUAYA_FECHA", "2026-10-16");
    c
}

fn demo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../pruebas/fixtures/sistema-demo")
}

fn directorio(nombre: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("suaya-cli-{}-{nombre}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn correr(c: &mut Command) -> Output {
    let s = c.output().expect("no se pudo ejecutar suaya");
    if !s.status.success() && s.status.code() == Some(1) {
        eprintln!("{}", String::from_utf8_lossy(&s.stderr));
    }
    s
}

#[test]
fn escanear_reportar_y_comparar() {
    let d = directorio("escanear");
    let cbom = d.join("demo.cbom.json");
    let s = correr(
        suaya()
            .arg("escanear")
            .arg(demo())
            .args(["-n", "Demo", "--perfil", "nist-ir-8547", "--anio", "2026"])
            .arg("-o")
            .arg(&cbom)
            .arg("-r")
            .arg(d.join("reporte.html")),
    );
    assert_eq!(s.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&cbom).unwrap()).unwrap();
    assert_eq!(v["bomFormat"], "CycloneDX");
    assert_eq!(v["specVersion"], "1.7");
    assert!(v["declarations"].is_object(), "falta la atestación CDXA");
    let html = std::fs::read_to_string(d.join("reporte.html")).unwrap();
    assert!(html.starts_with("<!doctype html>"));
    assert!(!html.contains("<script"));

    // Reporte desde el CBOM, en pantalla y en Markdown.
    let s = correr(suaya().arg("reporte").arg(&cbom));
    assert_eq!(s.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&s.stdout).contains("# "));

    // El sistema de demostración tiene hallazgos críticos: --fallar-en 1 da 2.
    let s = correr(
        suaya()
            .arg("escanear")
            .arg(demo())
            .arg("-o")
            .arg(d.join("otra.json"))
            .args(["--fallar-en", "1"]),
    );
    assert_eq!(s.status.code(), Some(2));

    // Comparar un CBOM consigo mismo no muestra regresión.
    let s = correr(
        suaya()
            .arg("comparar")
            .arg(&cbom)
            .arg(&cbom)
            .arg("--fallar-si-empeora"),
    );
    assert_ne!(s.status.code(), Some(1));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn llaves_firmar_y_verificar() {
    let d = directorio("firma");
    let cbom = d.join("x.cbom.json");
    let prefijo = d.join("prueba");
    let s = correr(
        suaya()
            .arg("escanear")
            .arg(demo().join("etc/pki"))
            .arg("-o")
            .arg(&cbom),
    );
    assert_eq!(s.status.code(), Some(0));
    let s = correr(
        suaya()
            .env("PRUEBA_CLAVE", "una frase de paso de prueba")
            .arg("llaves")
            .arg(&prefijo)
            .args(["--clave-env", "PRUEBA_CLAVE"]),
    );
    assert_eq!(s.status.code(), Some(0));
    let privada = d.join("prueba.privada.json");
    let publica = d.join("prueba.publica.json");
    let texto = std::fs::read_to_string(&privada).unwrap();
    assert!(
        texto.contains("\"cifrado\"") && !texto.contains("\"secreto\""),
        "la llave privada no quedó cifrada"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let modo = std::fs::metadata(&privada).unwrap().permissions().mode();
        assert_eq!(modo & 0o077, 0, "la llave privada es legible por otros");
    }
    // Sin la frase de paso no se puede firmar.
    let s = correr(
        suaya()
            .arg("firmar")
            .arg(&cbom)
            .arg("--llave")
            .arg(&privada),
    );
    assert_eq!(s.status.code(), Some(1));
    let s = correr(
        suaya()
            .env("SUAYA_CLAVE_FIRMA", "una frase de paso de prueba")
            .arg("firmar")
            .arg(&cbom)
            .arg("--llave")
            .arg(&privada),
    );
    assert_eq!(s.status.code(), Some(0));
    let s = correr(
        suaya()
            .arg("verificar")
            .arg(&cbom)
            .arg("--llave-publica")
            .arg(&publica),
    );
    assert_eq!(s.status.code(), Some(0));
    // Un solo byte cambiado invalida la firma: código 3.
    let mut b = std::fs::read(&cbom).unwrap();
    let i = b.len() / 2;
    b[i] ^= 1;
    std::fs::write(&cbom, &b).unwrap();
    let s = correr(
        suaya()
            .arg("verificar")
            .arg(&cbom)
            .arg("--llave-publica")
            .arg(&publica),
    );
    assert_eq!(s.status.code(), Some(3));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn ingles_y_ordenes_auxiliares() {
    let s = correr(suaya().args(["--idioma", "en", "--help"]));
    assert_eq!(s.status.code(), Some(0));
    let ayuda = String::from_utf8_lossy(&s.stdout);
    assert!(ayuda.contains("Usage:") && ayuda.contains("Exit codes"));

    let s = correr(suaya().env("SUAYA_IDIOMA", "en").arg("perfiles"));
    assert_eq!(s.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&s.stdout).contains("nist-ir-8547"));

    let s = correr(suaya().arg("conocimiento"));
    assert_eq!(s.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&s.stdout).contains("Algoritmos registrados"));

    let s = correr(suaya().arg("manual"));
    assert_eq!(s.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&s.stdout).contains(".TH"));

    for interprete in ["bash", "zsh", "fish", "powershell"] {
        let s = correr(suaya().args(["completado", interprete]));
        assert_eq!(s.status.code(), Some(0), "{interprete}");
        assert!(String::from_utf8_lossy(&s.stdout).contains("escanear"));
    }

    // Orden desconocida: error de uso (código 1, el 2 es del umbral).
    let s = correr(suaya().arg("no-existe"));
    assert_eq!(s.status.code(), Some(1));
    // Ruta inexistente: error controlado.
    let s = correr(suaya().args(["reporte", "/no/existe.json"]));
    assert_eq!(s.status.code(), Some(1));
}

#[test]
fn idioma_del_sistema_y_nombres_en_ingles() {
    let texto = |s: &Output| String::from_utf8_lossy(&s.stdout).into_owned();
    // La configuración regional elige el inglés; SUAYA_IDIOMA y LC_ALL=C la anulan.
    let s = correr(suaya().env("LANG", "en_US.UTF-8").arg("--help"));
    let ayuda = texto(&s);
    assert!(
        ayuda.contains("Usage: suaya [OPTIONS] <COMMAND>"),
        "{ayuda}"
    );
    assert!(ayuda.contains("  scan ") && !ayuda.contains("escanear"));
    let s = correr(
        suaya()
            .env("LANG", "en_US.UTF-8")
            .env("SUAYA_IDIOMA", "es")
            .arg("perfiles"),
    );
    assert!(texto(&s).contains("Perfiles de política"));
    let s = correr(
        suaya()
            .env("LANG", "en_US.UTF-8")
            .env("LC_ALL", "C")
            .arg("perfiles"),
    );
    assert!(texto(&s).contains("Perfiles de política"));
    let s = correr(suaya().args(["--language", "en", "profiles"]));
    assert_eq!(s.status.code(), Some(0));
    assert!(texto(&s).contains("use --profile <id>"));

    // Ayuda de una orden en inglés: nombres, valores y uso en inglés.
    let s = correr(suaya().env("SUAYA_IDIOMA", "en").args(["scan", "--help"]));
    let ayuda = texto(&s);
    assert!(
        ayuda.contains("Usage: suaya scan [OPTIONS] <PATHS>..."),
        "{ayuda}"
    );
    assert!(ayuda.contains("--output <OUTPUT>") && ayuda.contains("--fail-on <PRIORITY>"));
    assert!(!ayuda.contains("--salida") && !ayuda.contains("--ayuda"));

    // Opciones y alias de perfil en inglés con la interfaz en cualquier idioma,
    // y opciones en español con la interfaz en inglés.
    let d = directorio("ingles");
    let legado = demo().join("legado");
    for (idioma, archivo) in [("en", "en.json"), ("es", "es.json")] {
        let s = correr(
            suaya()
                .env("SUAYA_IDIOMA", idioma)
                .args([
                    "scan",
                    "--profile",
                    "eu-roadmap",
                    "--threads",
                    "1",
                    "--output",
                ])
                .arg(d.join(archivo))
                .arg(&legado),
        );
        assert_eq!(s.status.code(), Some(0), "{idioma}");
        let cbom = std::fs::read_to_string(d.join(archivo)).unwrap();
        assert!(cbom.contains("\"ue-hoja-de-ruta\""), "{idioma}");
    }
    let s = correr(
        suaya()
            .env("SUAYA_IDIOMA", "en")
            .args(["escanear", "--perfil", "uk-ncsc", "--salida"])
            .arg(d.join("mixto.json"))
            .arg(&legado),
    );
    assert_eq!(s.status.code(), Some(0));
    // En inglés, el sistema sin nombre y la descripción del CBOM no quedan en español.
    let cbom = std::fs::read_to_string(d.join("en.json")).unwrap();
    assert!(cbom.contains("Scanned system") && !cbom.contains("Sistema escaneado"));

    for (idioma, orden, nombre) in [
        ("en", "completions", "scan"),
        ("es", "completado", "escanear"),
    ] {
        let s = correr(suaya().env("SUAYA_IDIOMA", idioma).args([orden, "bash"]));
        assert_eq!(s.status.code(), Some(0), "{idioma}");
        assert!(texto(&s).contains(nombre), "{idioma}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn diagnosticar_puerto_cerrado_json_y_umbral() {
    let d = directorio("diagnosticar");
    let puerto = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let json = d.join("diagnostico.json");
    let objetivo = format!("tls://127.0.0.1:{puerto}");

    // Sin umbral, un hallazgo crítico no cambia el código de salida.
    let s = correr(suaya().args(["diagnosticar", &objetivo]));
    assert_eq!(s.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&s.stdout).contains("CON-TCP"));

    let s = correr(
        suaya()
            .args(["diagnose", &objetivo, "--fallar-en", "critico", "--json"])
            .arg(&json),
    );
    assert_eq!(s.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
    let diag = &v["diagnosticos"][0];
    assert_eq!(diag["objetivo"], objetivo);
    assert_eq!(
        diag["conectividad"]["direcciones"][0]["estado"],
        "rechazado"
    );
    assert_eq!(diag["hallazgos"][0]["codigo"], "CON-TCP");
    assert_eq!(diag["hallazgos"][0]["nivel"], "critico");

    // Un nivel inválido es un error de uso.
    let s = correr(suaya().args(["diagnosticar", &objetivo, "--fallar-en", "grave"]));
    assert_eq!(s.status.code(), Some(1));
}

#[test]
fn contexto_organizacional_y_excepciones() {
    let d = directorio("contexto");
    let contexto = d.join("contexto.toml");
    std::fs::write(
        &contexto,
        r#"
[organizacion]
horizonte_cuantico = 2035

[[sistema]]
nombre = "Heredados"
responsable = "operaciones@ejemplo.mx"
criticidad = "baja"
rutas = ["legado/**"]

[[excepcion]]
id = "EXC-1"
justificacion = "Se retira en 2027."
vence = "2027-06-30"
rutas = ["legado/**"]
"#,
    )
    .unwrap();
    let legado = demo().join("legado");
    let cbom = d.join("cbom.json");
    // Sin contexto hay hallazgos críticos; con la excepción vigente no cuentan.
    let s = correr(
        suaya()
            .arg("escanear")
            .arg(&legado)
            .args(["--fallar-en", "1", "-o"])
            .arg(&cbom),
    );
    assert_eq!(s.status.code(), Some(2));
    let s = correr(
        suaya()
            .arg("escanear")
            .arg(&legado)
            .args(["--fallar-en", "1", "--organizacion"])
            .arg(&contexto)
            .arg("-o")
            .arg(&cbom)
            .arg("-r")
            .arg(d.join("reporte.md")),
    );
    assert_eq!(
        s.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&s.stdout)
    );
    let texto = String::from_utf8_lossy(&s.stdout);
    assert!(texto.contains("excepción EXC-1"), "{texto}");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&cbom).unwrap()).unwrap();
    let propiedades = |c: &serde_json::Value, nombre: &str| -> Vec<String> {
        c["properties"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["name"] == nombre)
            .filter_map(|p| p["value"].as_str().map(str::to_string))
            .collect()
    };
    assert!(propiedades(&v["metadata"], "suaya:horizonte-cuantico") == vec!["2035".to_string()]);
    let componentes = v["components"].as_array().unwrap();
    assert!(
        componentes
            .iter()
            .any(|c| propiedades(c, "suaya:sistema") == vec!["Heredados".to_string()])
    );
    assert!(
        componentes
            .iter()
            .any(|c| propiedades(c, "suaya:excepcion") == vec!["EXC-1".to_string()])
    );
    let reporte = std::fs::read_to_string(d.join("reporte.md")).unwrap();
    assert!(
        reporte.contains("## Contexto de la organización"),
        "{reporte}"
    );
    assert!(
        reporte.contains("| EXC-1 | 2027-06-30 | Vigente |"),
        "{reporte}"
    );

    // Un contexto inválido es un error de uso, no un resultado parcial.
    std::fs::write(
        &contexto,
        "[[excepcion]]\nid = \"X\"\njustificacion = \"j\"\nvence = \"mañana\"\nrutas = [\"a\"]\n",
    )
    .unwrap();
    let s = correr(
        suaya()
            .arg("escanear")
            .arg(&legado)
            .arg("--organizacion")
            .arg(&contexto)
            .arg("-o")
            .arg(&cbom),
    );
    assert_eq!(s.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&s.stderr).contains("fecha de vencimiento"));
}
