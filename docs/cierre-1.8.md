# Cierre SUAYA 1.8.0

Fecha: 9 de diciembre de 2026, America/Mazatlan (las marcas UTC pueden decir 10 de diciembre). Desarrollada en la rama `version-1.8` del repositorio y fusionada a `main` con el PR 6 (identidad visual y experiencia en inglés). Este cierre acredita cambios y pruebas locales y del CI de GitHub; no es una certificación ni una auditoría independiente.

## Alcance

| Área | Cambio | Validación |
|---|---|---|
| Identidad visual | `marca/` con el logotipo, el emblema sin texto y el ícono (generados con `scripts/marca.py`); app de macOS rediseñada (encabezado con emblema, lema y greca, tarjetas, indicadores de activos, críticos y cobertura, menú de exportación, etiquetas de nivel; resultados conservados al cambiar de sección; versión leída del paquete); ícono de la app y del volumen del DMG; panel web con la marca, emblema en `/panel/emblema.png`, indicadores y etiquetas de color | App recorrida en pantalla con un escaneo de la demostración (116 activos, 20 críticos, cobertura completa) y un diagnóstico de `127.0.0.1` en modo oscuro; panel recorrido en el navegador integrado en modo claro y oscuro, sin errores en la consola; bandera de ícono del volumen comprobada al montar el DMG; la prueba del panel verifica también la ruta del emblema y sus cabeceras |
| Experiencia en inglés | `README.en.md`; idioma tomado de `LC_ALL`, `LC_MESSAGES` y `LANG` si no se indica `--idioma` ni `SUAYA_IDIOMA`; `--language` funcional; nombre en inglés para cada orden y opción (los nombres en español se aceptan siempre); valores y perfiles en inglés; textos restantes traducidos; `suaya-api` con idioma configurable; instaladores con `PREFIX`/`--uninstall` y `-Uninstall` | 2 pruebas nuevas (configuración regional y nombres en inglés en los dos idiomas); batería completa también con `LANG=en_US.UTF-8`; reporte, CBOM, SARIF y CSV en inglés sin líneas en español (`ingles.log`); CBOM y SARIF en inglés válidos contra sus esquemas |
| Lema y subtítulo | «Cuida lo que te protege.» («Protect what protects you.») y «Del inventario a la migración poscuántica» en la CLI, la página de manual, la app, el panel y los README | Ayuda y página de manual en los dos idiomas |
| Seguridad | `serde_json` 1.0.157 (RUSTSEC-2026-0649, 0650 y 0659); se retira `ed25519-dalek` y con él `curve25519-dalek` (RUSTSEC-2026-0620): la llave pública Ed25519 de una PKCS#8 se deriva con AWS-LC; excepción documentada en `.trivyignore.yaml` para CVE-2026-136270 de `libc6` en la imagen base | cargo-deny aprobado; prueba nueva con el vector 1 de RFC 8032; capas de distroless `cc-debian12:nonroot` revisadas: sin archivos setuid ni setgid y con `libc6 2.36-9+deb12u14`; Trivy aprobado en el CI |
| Publicación | Manual 1.8 (el 1.7 queda como histórico), README con la versión publicada, versión 1.8.0 en la acción de GitHub, la plantilla de GitLab, los ganchos de pre-commit y `docs/publicacion.md`; excepción de gitleaks extendida a los manifiestos archivados | YAML válido (`workflows.log`); gitleaks sin hallazgos |

## Resultados

- 199 pruebas Rust aprobadas, sin fallos (`validacion/tests.log`): 196 heredadas de 1.7 y 3 nuevas. La batería completa también pasa con `LANG=en_US.UTF-8`, la configuración regional de los runners de macOS.
- Clippy con `-D warnings` y formato sin observaciones (`clippy.log`, `fmt.log`).
- Python: 2 pruebas de empaquetado, 4 regresiones de seguridad y 4 de imágenes aprobadas; regresión real de exportación de la GUI aprobada (`python.log`, `regresiones.log`, `imagenes.log`, `gui-regresion.log`).
- CBOM de demostración en español y en inglés: 0 errores contra CycloneDX 1.7; SARIF en los dos idiomas: 0 errores contra SARIF 2.1.0, 145 resultados (`schema.log`).
- cargo-deny: advisories, bans, licenses y sources aprobados (`deny.log`). Semgrep: 7 reglas, 81 archivos, 0 hallazgos (`semgrep.log`). Gitleaks: 0 hallazgos (`gitleaks.log`).
- Cobertura de líneas de fuentes propios: **81.44 %** (25534 líneas, 4740 no cubiertas; `coverage-source.json`), frente a 81.38 % en 1.7. No es cobertura de ramas.
- *Fuzzing* sancov de tres objetivos, 30 s cada uno, sin fallos, tiempos agotados ni exceso de memoria: `escaneres` 687647 ejecuciones, `importar_cbom` 867914 y `protocolos` 572339 (`fuzz.log`). Corpus completo en `fuzz-corpus.zip`; en `fuzz/corpus` quedan las semillas legibles.
- Compilación reproducible de CLI y API en dos rutas distintas con hashes idénticos (`reproducibilidad.log`).
- App y DMG arm64 con firma ad hoc verificada y `hdiutil verify` válido (`package.log`, `dmg.sha256`); el DMG no forma parte de la publicación en GitHub.
- CI de GitHub sobre el PR 6: las ocho verificaciones aprobadas en Linux y macOS (pruebas, versión mínima de Rust 1.89, compilación reproducible, cargo-deny, SAST y secretos, Trivy, esquema del CBOM).
- Las evidencias de 1.7 están en `validacion/heredado-1.7/` y no describen esta entrega.

## Cambio de comportamiento

Sin `--idioma` ni `SUAYA_IDIOMA`, una configuración regional en inglés, o en una lengua distinta del español y el portugués, produce la interfaz y los reportes en inglés. `C` y `POSIX` conservan el español. Para mantener el español en un entorno en inglés: `SUAYA_IDIOMA=es`.

## Límites

- La app de macOS sigue solo en español, y su modo claro no se revisó en pantalla (los colores son adaptables por diseño). La documentación detallada, las entradas de la acción de GitHub, la plantilla de GitLab y el archivo de organización siguen en español; el panel muestra los datos del servidor en el idioma con que se arrancó.
- El logotipo completo (`marca/suaya-logotipo.png`) aún muestra el lema y el subtítulo anteriores; el emblema y el ícono no llevan texto.
- `.trivyignore.yaml` tiene dos excepciones con caducidad: CVE-2026-84782 (`libssl3`) el 15 de diciembre de 2026 y CVE-2026-136270 (`libc6`) el 9 de enero de 2027. Al vencer, el CI vuelve a fallar si distroless no ha publicado una imagen corregida.
- El flujo de publicación nunca había terminado de principio a fin; la corrección del paso que creaba el borrador está en `main` desde 1.7, y esta es la primera publicación con el repositorio público, es decir, con atestaciones. Se recomienda un ensayo con una etiqueta de prueba antes de `v1.8.0`.
- Windows y el contenedor no se ejecutaron en sus plataformas fuera del CI. Notarización y Developer ID requieren la cuenta del propietario.
- Implementación y verificación por el mismo asistente: se recomienda revisión independiente antes de una distribución sensible.

## Reproducción

```sh
cargo test --workspace --locked
LANG=en_US.UTF-8 cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo deny --locked check
SUAYA_BIN="$PWD/target/release/suaya" SUAYA_API="$PWD/target/release/suaya-api" python3 pruebas/regresiones.py
python3 pruebas/regresion_gui.py
target/release/suaya escanear pruebas/fixtures/sistema-demo -o demo.json --sarif demo.sarif
LANG=en_US.UTF-8 target/release/suaya scan pruebas/fixtures/sistema-demo --output demo-en.json --report demo-en.md
python3 pruebas/validar-cbom.py demo.json
python3 scripts/cobertura.py
bash scripts/fuzz.sh
bash scripts/compilacion-reproducible.sh
SUAYA_BUILD_DIR=/private/tmp/suaya-build SUAYA_DMG=1 bash empaquetado/build-macos.sh
```
