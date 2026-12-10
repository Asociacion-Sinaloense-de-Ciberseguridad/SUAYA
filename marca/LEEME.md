# Marca de Suaya

| Archivo | Uso |
| --- | --- |
| `suaya-logotipo.png` | Logotipo completo con lema, fondo transparente (1024 px). Documentos y presentaciones. |
| `suaya-emblema.png` | Escudo sin texto, fondo transparente. Insignia de la app de macOS y base del ícono. |
| `suaya-icono.png` | Ícono de 1024 px de la app y del volumen del DMG; `empaquetado/build-macos.sh` genera `AppIcon.icns` a partir de él. |

El panel web usa una copia reducida del emblema en `crates/suaya-api/panel/emblema.png`.

Los derivados se generan desde el logotipo con:

```bash
uv run --with pillow python scripts/marca.py ruta/al/logotipo.png
```

## Colores

| Nombre | Hex | Dónde aparece |
| --- | --- | --- |
| Azul marino | `#0D1B3E` | Venado y letras «SUAYA» |
| Morado | `#4A1A90` | Escudo, filetes y acento de la interfaz |
| Azul | `#0A7FC8` | Escudo; fin del degradado |
| Guinda | `#800A22` | Bordado y rombo de la «A» |

El emblema es transparente y el venado es azul marino: sobre fondos oscuros va siempre en una insignia clara.

## Lema y subtítulo

| Español | Inglés |
| --- | --- |
| Cuida lo que te protege. | Protect what protects you. |
| Del inventario a la migración poscuántica. | From inventory to post-quantum migration. |

`suaya-logotipo.png` todavía muestra el lema y el subtítulo anteriores dentro de la imagen; se reemplazará cuando exista la versión actualizada del diseño. El emblema y el ícono no llevan texto.
