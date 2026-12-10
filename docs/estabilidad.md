# Contrato de estabilidad

Suaya sigue el [versionado semántico](https://semver.org/lang/es/) desde la versión 1.0.0. Este documento dice qué cubre esa promesa, para que se pueda automatizar sobre Suaya (integración continua, tableros, otras herramientas) sin temor a que una actualización menor lo rompa.

## Qué es estable

Lo siguiente solo cambia de forma incompatible en una versión mayor (2.0.0):

### Línea de órdenes

- Los nombres de las órdenes y sus alias en inglés: `escanear` (`scan`), `sondear` (`probe`), `diagnosticar` (`diagnose`), `kubernetes` (`k8s`), `reporte` (`report`), `comparar` (`diff`), `importar` (`import`), `perfiles` (`profiles`), `llaves` (`keygen`), `firmar` (`sign`), `verificar` (`verify`), `conocimiento` (`knowledge`), `tendencias` (`trends`, desde 1.7), y las órdenes auxiliares `completado` (`completions`, desde 1.8) y `manual`. Desde 1.8, con la interfaz en inglés la ayuda muestra el nombre inglés como principal; los dos nombres se aceptan siempre.
- Los nombres y el significado de las opciones documentadas en `suaya <orden> --ayuda`. Se pueden agregar opciones nuevas; una opción existente no se elimina ni cambia de significado. Desde 1.8 cada opción tiene además un nombre en inglés (`--salida` y `--output`, `--perfil` y `--profile`, `--fallar-en` y `--fail-on`...; la lista completa está en `OPCIONES_EN`, en `crates/suaya-cli/src/main.rs`), que forma parte de este contrato; los dos nombres se aceptan en cualquier idioma.
- Los identificadores de los perfiles incluidos y, desde 1.8, sus alias en inglés: `eu-roadmap` (`ue-hoja-de-ruta`), `uk-ncsc` (`ncsc-reino-unido`) y `template` (`plantilla`). El CBOM registra siempre el identificador.
- Los esquemas de objetivo de red: `tls://`, `ssh://`, `smtp://`, `imap://`, `pop3://`, `ldap://`, `postgres://`, `mysql://` y, desde 1.7, `ike://`, `ftp://`, `xmpp://`, `rdp://`, `dns://`, `oidc://` y `saml://`.
- El orden con que se elige el idioma: `--idioma` (o `--language`), `SUAYA_IDIOMA` y, desde 1.8, la configuración regional del sistema (`LC_ALL`, `LC_MESSAGES`, `LANG`); sin ninguno, español.
- Las variables de entorno `SUAYA_IDIOMA` (`es`, `en` y, desde 1.7, `pt`), `SUAYA_CLAVE_FIRMA`, `SUAYA_REGISTRO_USUARIO`, `SUAYA_REGISTRO_CLAVE`, `SUAYA_FECHA` y, desde 1.7, `SUAYA_CLAVE_ALMACEN` y `SUAYA_DNS`.

### Códigos de salida

| Código | Significado |
|---|---|
| 0 | Éxito. |
| 1 | Error: argumentos inválidos, archivo ilegible, conexión fallida, llave cifrada sin frase de paso. |
| 2 | Se alcanzó el umbral pedido con `--fallar-en` o `--fallar-si-empeora`. |
| 3 | `verificar`: la firma no es válida. |
| 4 | `--fallar-si-incompleto`: hubo avisos o archivos omitidos (resultado parcial). |

### Formato del CBOM

- El CBOM es CycloneDX 1.7 válido contra el esquema oficial. Una versión menor puede adoptar una versión menor posterior de CycloneDX solo si sigue siendo legible por quien lee 1.7.
- Las propiedades `suaya:` existentes conservan su nombre y el tipo de su valor: `suaya:riesgo`, `suaya:accion`, `suaya:prioridad`, `suaya:prioridad-etiqueta`, `suaya:capacidad`, `suaya:madurez-ecosistema`, `suaya:fuente-madurez`, `suaya:justificacion`, `suaya:advertencia`, `suaya:nota`, `suaya:contexto`, `suaya:identidad-llave`, `suaya:biblioteca`, `suaya:garantia`, `suaya:retiro`, `suaya:plazo`, `suaya:cumplimiento`, `suaya:cumplimiento-nota`, `suaya:perfil`, `suaya:perfil-politica`, `suaya:perfil-referencia`, `suaya:ruta-escaneada`, `suaya:idioma`, `suaya:base-conocimiento`, `suaya:version-algoritmos` y `suaya:version-madurez`; desde 1.7, `suaya:tipo-protocolo`, `suaya:sistema`, `suaya:responsable`, `suaya:criticidad`, `suaya:exposicion`, `suaya:mosca-vida-datos`, `suaya:mosca-migracion`, `suaya:mosca-horizonte`, `suaya:mosca-holgura`, `suaya:excepcion`, `suaya:excepcion-vence`, `suaya:excepcion-vigente`, `suaya:excepcion-justificacion`, `suaya:excepcion-aprobada-por`, `suaya:horizonte-cuantico`, `suaya:contexto-sistema` y `suaya:contexto-excepcion`. Se pueden agregar propiedades nuevas.
- Los valores con vocabulario cerrado (riesgo, acción, prioridad del 1 al 4, estado de cumplimiento) solo crecen: no se renombra ni se elimina un valor existente.
- Las referencias `bom-ref` son deterministas: el mismo activo en el mismo lugar conserva su referencia entre versiones menores, para que `comparar` funcione entre un escaneo hecho con 1.0 y otro hecho con 1.x.
- Suaya 1.x lee cualquier CBOM producido por Suaya 1.0 o posterior.

### Otros formatos (desde 1.7)

- SARIF 2.1.0 válido contra el esquema oficial; los identificadores de regla (`suaya/<receta>` o `suaya/<riesgo>`) y la huella `suayaReferencia/v1` son estables.
- Las columnas del CSV y los campos de JSON Lines y de los tickets solo crecen, al final o como campos nuevos.
- Los nombres y las etiquetas de las métricas de `diagnosticar --metricas` (`suaya_diagnostico_*`) solo crecen.
- El esquema de `--organizacion` y de `remediacion.toml`: los campos nuevos serán opcionales.

### Firma

- El formato `suaya-firma-1` (archivo `.firma`) y el de las llaves (`.privada.json`, `.publica.json`). Una firma hecha con 1.0 se verifica con cualquier 1.x. Si un algoritmo dejara de considerarse seguro, se agregaría un formato nuevo y el anterior seguiría verificándose con una advertencia.

### Base de conocimiento

- El esquema de los archivos de `conocimiento/` (`algoritmos.toml`, `madurez.toml`, `codigo.toml`, `bibliotecas.toml`, los perfiles y el catálogo de traducción). Una base propia escrita para 1.0 se puede pasar con `--base-conocimiento` a cualquier 1.x; los campos nuevos serán opcionales.

## Qué no es estable

- **La clasificación.** El riesgo, la acción o la prioridad de un activo pueden cambiar en una versión menor o de parche cuando cambia el conocimiento: un algoritmo se debilita, sale un estándar, la madurez del ecosistema avanza, una biblioteca llega a su fin de soporte. Ese es el propósito de la herramienta. Cada CBOM registra la versión de cada base (`suaya:version-algoritmos`, `suaya:version-madurez`) para saber con qué criterio se clasificó.
- **Los textos.** Las justificaciones, los avisos, la ayuda y los reportes en Markdown y HTML pueden cambiar de redacción en cualquier versión. No los analice con expresiones regulares: lea las propiedades del CBOM.
- **Qué se detecta.** Las versiones nuevas detectan más cosas; un CBOM puede crecer al actualizar Suaya sin que el sistema haya cambiado. `comparar` distingue los activos nuevos de los que empeoraron.
- **Las bibliotecas de Rust** (`suaya-core`, `suaya-escaneo`, `suaya-cbom`, `suaya-red`). Su API pública es interna del proyecto y puede cambiar en versiones menores hasta que se publique en crates.io con su propio compromiso.
- **La salida en pantalla** de `escanear`, `sondear` y `diagnosticar`, pensada para personas. Para automatizar, use el JSON de `diagnosticar --json`: sus campos y los códigos de hallazgo (`CERT-VENCE`, `KEX-PQ`...) solo crecen; los textos de los mensajes pueden cambiar.

## Obsolescencia

Antes de retirar algo estable en una versión mayor, se marca como obsoleto en al menos una versión menor previa: sigue funcionando, muestra un aviso y el [registro de cambios](../CHANGELOG.md) lo anuncia con la alternativa.

## Versión mínima de Rust

Compilar Suaya requiere Rust 1.89 o posterior. Subir esa versión no se considera un cambio incompatible, pero solo se hace en una versión menor y se anuncia en el registro de cambios.
