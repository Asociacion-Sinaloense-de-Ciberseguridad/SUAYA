//! # suaya-cbom
//!
//! - [`exportar`]: traduce el inventario de Suaya a un CBOM CycloneDX 1.7.
//! - [`lectura`]: interpreta un CBOM generado por Suaya.
//! - [`reporte`]: produce el reporte ejecutivo en español (Markdown).
//! - [`comparar`](mod@comparar): compara dos CBOM para seguir el avance de una migración.
//! - [`formatos`]: SARIF, CSV, JSON Lines, tickets e inventario PCI DSS.
//! - [`tendencias`]: evolución de varios CBOM en el tiempo.
//!
//! La clasificación de Suaya viaja dentro del CBOM como propiedades con el
//! prefijo `suaya:`, de modo que el CBOM es autosuficiente: cualquier
//! herramienta CycloneDX lo lee, y Suaya puede reconstruir su reporte sin
//! volver a escanear.

pub mod comparar;
pub mod exportar;
pub mod firma;
pub mod formatos;
pub mod lectura;
pub mod reporte;
pub mod tendencias;

pub use comparar::comparar;
pub use exportar::{OpcionesCbom, generar};
pub use lectura::{CbomLeido, leer};
pub use reporte::{reporte_html, reporte_markdown};

/// Limpia los caracteres de control de cada texto de un documento (no de las
/// claves): lo que sale de un CBOM acaba en terminales, hojas de cálculo y
/// reportes. Ver [`suaya_core::texto`].
fn limpiar_json(v: &mut serde_json::Value) {
    use serde_json::Value;
    match v {
        Value::String(s) => {
            if let std::borrow::Cow::Owned(x) = suaya_core::texto::una_linea(s) {
                *s = x;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(limpiar_json),
        Value::Object(o) => o.values_mut().for_each(limpiar_json),
        _ => {}
    }
}

/// Versión de la especificación CycloneDX que emite Suaya.
pub const VERSION_CYCLONEDX: &str = "1.7";
