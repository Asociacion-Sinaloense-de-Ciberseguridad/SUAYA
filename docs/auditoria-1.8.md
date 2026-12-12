# Revisión de la auditoría automática de la 1.8.0

Fecha: 12 de diciembre de 2026. Se recibió un reporte automático de ocho hallazgos sobre la 1.8.0. Cada uno se contrastó con el código y, cuando se pudo, con una prueba. Es una revisión del propio proyecto, no una auditoría independiente: el [alcance propuesto](auditoria.md) para una sigue pendiente.

## Resultado

| # | Hallazgo del reporte | Gravedad declarada | Resultado | Gravedad evaluada |
|---|---|---|---|---|
| 1 | Sin validación de entradas en la CLI y la API | Crítica | **Parcial.** La validación existe y no hay inyección de órdenes, pero faltaba limpiar el texto ajeno que se muestra. Corregido | Media |
| 2 | Secretos en memoria sin borrar | Crítica | **Cierto.** Corregido | Baja |
| 3 | Verificación débil de certificados como alternativa | Crítica | **Falso** | Ninguna |
| 4 | Datos sensibles en registros | Alta | **Falso** | Ninguna |
| 5 | API sin límite de peticiones | Alta | **Falso** en lo que afirma; al comprobarlo se halló que faltaba un plazo por conexión. Corregido | Baja |
| 6 | Dependencias sin actualizar, con vulnerabilidades | Alta | **Falso.** Hay versiones más nuevas, sin avisos de seguridad pendientes | Ninguna |
| 7 | Sin pruebas de seguridad | Media | **Falso** | Ninguna |
| 8 | Documentación de seguridad desactualizada | Media | **Cierto.** Corregido | Baja |

## Corregido en la 1.8.1

### Texto ajeno con secuencias de escape (CWE-150)

Un servidor SSH, un certificado, un nombre de archivo o un CBOM ajeno podían incluir caracteres de control que Suaya imprimía tal cual. Con un banner preparado se logró borrar la pantalla de quien diagnosticaba y escribir «Sin hallazgos» en su lugar. El daño demostrado es engañar a quien decide con lo que ve; no se demostró ejecución de código.

Se corrigió en el modelo de activos, el diagnóstico, la lectura de CBOM y la impresión de la CLI (`suaya_core::texto`). Se comprobó en la 1.8.0; las publicaciones 1.5.0 a 1.7.0 tampoco filtraban caracteres de control.

### Fórmulas y HTML en `tendencias` (CWE-1236 y CWE-79)

`suaya tendencias --formato csv` copiaba sin proteger la fecha y el nombre del sistema, que salen del CBOM: un CBOM ajeno podía dejar una fórmula en la hoja de cálculo. En Markdown, la fecha admitía HTML. El CSV del inventario ya tenía esta protección; ahora cubre también fórmulas tras espacios y en ancho completo.

### Conexiones a medias en la API (CWE-400)

Una conexión que no terminaba su cabecera quedaba abierta sin límite, de modo que otro proceso del equipo podía agotar las conexiones. Ahora hay 10 segundos para la cabecera, 10 para el cuerpo y un tope de 128 conexiones. La API solo escucha en loopback, lo que ya limitaba el alcance.

### Secretos en memoria (CWE-226)

Claves de registros, tokens, llaves de cliente, frases de paso, llaves derivadas y copias descifradas se borran al dejar de usarse. `zeroize` ya estaba en el árbol de dependencias por rustls. Sus límites están en el [modelo de amenazas](modelo-de-amenazas.md).

### Defensa adicional

El cliente HTTP rechaza rutas con caracteres de control o espacios, que podrían venir de una redirección. Los saltos de línea ya no podían llegar hasta ahí.

## Verificación de la 1.8.1

- 207 pruebas Rust aprobadas, 8 de ellas nuevas, también con `LANG=en_US.UTF-8`; regresiones de seguridad, de imágenes, de empaquetado y de exportación de la app.
- Los ataques descritos se repitieron contra la 1.8.0 y contra la corrección: un CBOM con carga en todos sus textos, por cada formato de `reporte`, `tendencias` y `comparar`; un servidor SSH hostil; un certificado y un nombre de archivo preparados; y 650 intentos de acceso a la API.
- El escaneo de la demostración produce el mismo inventario, CSV y resumen que la 1.8.0.
- Las llaves de firma de la 1.8.0 funcionan en la 1.8.1 y al revés, con y sin frase de paso.
- cargo-deny, Semgrep y Gitleaks sin observaciones; *fuzzing* de tres objetivos, 30 segundos cada uno, sin fallos.
- La evidencia de `validacion/` corresponde a la 1.8.0.

## Hallazgos que no se sostienen

- **3, certificados.** No hay ninguna alternativa débil. Los verificadores permisivos (`SinVerificar`, `SoloFamilia`, `Observador`) solo se usan en sondeos que leen la cadena y cierran tras el saludo, sin enviar credenciales ni datos; si rechazaran un certificado vencido, el inventario no lo reportaría. El cliente que sí envía credenciales (`http.rs`) siempre verifica y rechaza `insecure-skip-tls-verify`.
- **4, registros.** Suaya no usa ninguna biblioteca de registro. La API escribe eventos con usuario, operación y resultado, sin tokens, direcciones ni rutas. Lo que imprime la CLI es el resultado que se pidió.
- **1, inyección.** Los tres programas que Suaya ejecuta (`security` de macOS, ayudantes de credenciales de Docker y complementos del kubeconfig) se invocan sin intérprete de órdenes. La API rechaza rutas, campos desconocidos y perfiles que no estén incluidos.
- **5, límites.** 650 intentos con un token falso en un minuto: 600 respuestas 401 y 50 respuestas 429, con un usuario legítimo atendido durante el ataque. Cada usuario tiene 60 peticiones por minuto.
- **6, dependencias.** `cargo deny check` con la base de RustSec del 12 de diciembre: sin avisos.
- **7, pruebas.** Hay pruebas de seguridad de la API, la firma, las imágenes y el registro, pruebas de robustez por mutación en tres crates y tres objetivos de *fuzzing*.

El reporte pide además integrar `cargo-deny` y el *fuzzing* en la integración continua: los dos están ahí, junto con Semgrep, Gitleaks y Trivy. También cita `importar_cbom.rs` en `suaya-cbom`, que no existe, y describe a Suaya como un *framework* de automatización de infraestructura con servidores web y VPN; es un inventario criptográfico que los analiza.
