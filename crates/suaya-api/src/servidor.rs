//! Conexiones HTTP con plazo y tope.
//!
//! `axum::serve` no configura el temporizador de hyper, y sin él una conexión
//! que manda la cabecera a medias queda abierta para siempre: otro proceso del
//! equipo podría agotar los descriptores de la API (CWE-400).

use std::{future::Future, pin::pin, sync::Arc, time::Duration};

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};

/// Plazo para recibir la cabecera completa; también cierra conexiones ociosas.
pub const PLAZO_CABECERA: Duration = Duration::from_secs(10);
/// Conexiones simultáneas; las demás esperan su turno.
pub const MAXIMO_CONEXIONES: usize = 128;
/// Al apagar, tiempo para que terminen las peticiones en curso.
const PLAZO_APAGADO: Duration = Duration::from_secs(30);

/// Atiende hasta que `apagar` termina y deja acabar las peticiones en curso.
pub async fn servir(
    escucha: TcpListener,
    rutas: Router,
    plazo_cabecera: Duration,
    apagar: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let cupos = Arc::new(Semaphore::new(MAXIMO_CONEXIONES));
    let (cerrar, _) = watch::channel(false);
    let mut apagar = pin!(apagar);
    loop {
        // El cupo se toma antes de aceptar: las conexiones de más esperan en la
        // cola del sistema, sin gastar memoria de la API.
        let cupo = tokio::select! {
            c = cupos.clone().acquire_owned() => c.map_err(std::io::Error::other)?,
            () = &mut apagar => break,
        };
        let socket = tokio::select! {
            r = escucha.accept() => match r {
                Ok((s, _)) => s,
                Err(_) => {
                    // Falla pasajera (p. ej. sin descriptores): no girar en vacío.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut apagar => break,
        };
        let rutas = rutas.clone();
        let mut cierre = cerrar.subscribe();
        tokio::spawn(async move {
            let _cupo = cupo;
            let mut conexion = pin!(
                http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(plazo_cabecera)
                    .serve_connection(TokioIo::new(socket), TowerToHyperService::new(rutas))
            );
            // Un error aquí es del cliente (cortó o tardó): no hay nada que hacer.
            tokio::select! {
                _ = conexion.as_mut() => {}
                _ = cierre.changed() => {
                    conexion.as_mut().graceful_shutdown();
                    let _ = conexion.await;
                }
            }
        });
    }
    drop(escucha);
    let _ = cerrar.send(true);
    let _ = tokio::time::timeout(PLAZO_APAGADO, cupos.acquire_many(MAXIMO_CONEXIONES as u32)).await;
    Ok(())
}
