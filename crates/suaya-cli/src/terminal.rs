//! Escritura en la terminal.
//!
//! Última barrera contra las secuencias de escape en texto ajeno
//! ([`suaya_core::texto`]): el modelo y los lectores ya lo limpian, y aquí se
//! filtra todo lo que se imprime, también los mensajes de error.

use std::io::{ErrorKind, Write};

use suaya_core::texto::para_terminal;

/// Escribe en la salida estándar. Que el lector cierre antes (`suaya ... | head`)
/// no es un error: se deja de escribir y la orden termina con su código normal.
pub fn salida(texto: &str) {
    let mut s = std::io::stdout().lock();
    let r = s
        .write_all(para_terminal(texto).as_bytes())
        .and_then(|()| s.flush());
    if let Err(e) = r
        && e.kind() != ErrorKind::BrokenPipe
    {
        // Disco lleno o salida cerrada: el resultado quedaría incompleto.
        error(&format!("error: {e}\n"));
        std::process::exit(1);
    }
}

/// Escribe en la salida de errores; si no se puede, no hay a quién avisar.
pub fn error(texto: &str) {
    let _ = std::io::stderr()
        .lock()
        .write_all(para_terminal(texto).as_bytes());
}
