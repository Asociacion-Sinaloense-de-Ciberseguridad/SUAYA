//! Texto ajeno que se muestra a personas.
//!
//! Suaya muestra nombres que eligió otro: sujetos de certificados, banners de
//! servidores, registros de DNS, nombres de archivo. Con caracteres de control
//! ese texto puede mover el cursor, borrar la pantalla o escribir un resultado
//! falso en la terminal (CWE-150), y con controles bidireccionales de Unicode
//! puede leerse distinto de lo que dice. Aquí se vuelven visibles, para que
//! quien lee el inventario note la manipulación en vez de sufrirla.

use std::borrow::Cow;

/// ¿El carácter puede alterar cómo se presenta el texto que lo rodea?
fn altera_presentacion(c: char) -> bool {
    // C0, DEL y C1 (incluido U+009B, el CSI de un solo carácter).
    c.is_control()
        // Separadores de línea y de párrafo de Unicode.
        || matches!(c, '\u{2028}' | '\u{2029}')
        // Marcas, incrustaciones y aislamientos bidireccionales.
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

fn visible(s: &mut String, c: char) {
    use std::fmt::Write;
    let _ = write!(s, "\\u{{{:x}}}", c as u32);
}

/// Valor de una sola línea: los saltos y tabuladores pasan a espacios y los
/// demás caracteres de control se escriben como `\u{1b}`.
pub fn una_linea(t: &str) -> Cow<'_, str> {
    if !t.chars().any(altera_presentacion) {
        return Cow::Borrowed(t);
    }
    let mut s = String::with_capacity(t.len() + 16);
    for c in t.chars() {
        match c {
            '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}' => s.push(' '),
            c if altera_presentacion(c) => visible(&mut s, c),
            c => s.push(c),
        }
    }
    Cow::Owned(s)
}

/// Salida completa para la terminal: conserva saltos de línea (también
/// `\r\n`, de los CSV) y tabuladores, y hace visible lo demás.
pub fn para_terminal(t: &str) -> Cow<'_, str> {
    let mut siguientes = t.chars().peekable();
    let mut limpio = true;
    while let Some(c) = siguientes.next() {
        let permitido = matches!(c, '\n' | '\t') || (c == '\r' && siguientes.peek() == Some(&'\n'));
        if !permitido && altera_presentacion(c) {
            limpio = false;
            break;
        }
    }
    if limpio {
        return Cow::Borrowed(t);
    }
    let mut s = String::with_capacity(t.len() + 16);
    let mut siguientes = t.chars().peekable();
    while let Some(c) = siguientes.next() {
        match c {
            '\n' | '\t' => s.push(c),
            '\r' if siguientes.peek() == Some(&'\n') => s.push(c),
            c if altera_presentacion(c) => visible(&mut s, c),
            c => s.push(c),
        }
    }
    Cow::Owned(s)
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn lo_normal_no_cambia_ni_se_copia() {
        for t in [
            "CN=portal.ejemplo.mx, O=Compañía Ñandú",
            "日本語 🔐",
            "",
            "x\\u{1b}",
        ] {
            assert!(matches!(una_linea(t), Cow::Borrowed(x) if x == t));
            assert!(matches!(para_terminal(t), Cow::Borrowed(x) if x == t));
        }
        let csv = "a,b\r\n1,2\r\n\tc\n";
        assert!(matches!(para_terminal(csv), Cow::Borrowed(x) if x == csv));
    }

    #[test]
    fn los_controles_se_vuelven_visibles() {
        // Borrar pantalla, título de ventana, CSI de un carácter y texto invertido.
        assert_eq!(una_linea("x\u{1b}[2Jy"), "x\\u{1b}[2Jy");
        assert_eq!(una_linea("\u{1b}]0;T\u{7}"), "\\u{1b}]0;T\\u{7}");
        assert_eq!(una_linea("\u{9b}31m"), "\\u{9b}31m");
        assert_eq!(una_linea("a\u{202e}cod.exe"), "a\\u{202e}cod.exe");
        // Un valor no puede fabricar otra línea del resumen.
        assert_eq!(una_linea("a\nSin hallazgos\tb"), "a Sin hallazgos b");
        // Un retorno suelto permitiría sobrescribir la línea actual.
        assert_eq!(para_terminal("grave\rbueno\n"), "grave\\u{d}bueno\n");
        assert_eq!(para_terminal("l1\n\u{1b}[1Al2\n"), "l1\n\\u{1b}[1Al2\n");
    }
}
