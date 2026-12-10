"""Genera los recursos de marca de Suaya a partir del logotipo original.

Uso (Pillow no es dependencia del proyecto; se usa solo aquí):

    uv run --with pillow python scripts/marca.py ruta/al/logotipo.png

Escribe:
- marca/suaya-logotipo.png: el logotipo completo, con fondo transparente.
- marca/suaya-emblema.png: el escudo sin el texto, para insignias y el DMG.
- marca/suaya-icono.png: el ícono de 1024 px de la aplicación de macOS
  (placa clara con la rejilla de Apple: 824 px dentro de 1024).
- crates/suaya-api/panel/emblema.png: el emblema reducido del panel web.

El emblema es transparente y el venado es azul marino: sobre fondos oscuros
se coloca siempre en una insignia clara.
"""
import sys
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFilter

RAIZ = Path(__file__).resolve().parents[1]
# El texto «SUAYA» empieza en la fila 606 del logotipo de 1024 px.
FIN_EMBLEMA = 606


def emblema(logotipo):
    recorte = logotipo.crop((0, 0, logotipo.width, FIN_EMBLEMA * logotipo.height // 1024))
    caja = recorte.getchannel('A').point(lambda a: 255 if a > 8 else 0).getbbox()
    return recorte.crop(caja)


def cuadrado(imagen, margen):
    lado = max(imagen.size) + 2 * margen
    lienzo = Image.new('RGBA', (lado, lado), (0, 0, 0, 0))
    lienzo.paste(imagen, ((lado - imagen.width) // 2, (lado - imagen.height) // 2), imagen)
    return lienzo


def icono(escudo):
    lado, escala = 1024, 4
    grande = lado * escala
    x0 = y0 = 100 * escala
    x1 = y1 = (100 + 824) * escala
    radio = 185 * escala
    lienzo = Image.new('RGBA', (grande, grande), (0, 0, 0, 0))
    mascara = Image.new('L', (grande, grande), 0)
    ImageDraw.Draw(mascara).rounded_rectangle((x0, y0, x1, y1), radio, fill=255)
    # Sombra suave bajo la placa.
    sombra = Image.new('L', (grande, grande), 0)
    ImageDraw.Draw(sombra).rounded_rectangle((x0, y0 + 14 * escala, x1, y1 + 14 * escala), radio, fill=90)
    sombra = sombra.filter(ImageFilter.GaussianBlur(18 * escala))
    lienzo.paste(Image.new('RGBA', (grande, grande), (13, 27, 62, 255)), (0, 0), sombra)
    # Placa: degradado vertical de blanco a lavanda muy claro.
    degradado = Image.new('RGBA', (1, grande))
    for y in range(grande):
        t = max(0.0, min(1.0, (y - y0) / (y1 - y0)))
        color = tuple(int(a + (b - a) * t) for a, b in zip((255, 255, 255), (236, 234, 246)))
        degradado.putpixel((0, y), color + (255,))
    lienzo.paste(degradado.resize((grande, grande)), (0, 0), mascara)
    # Filete interior morado, muy tenue.
    filete = Image.new('L', (grande, grande), 0)
    ImageDraw.Draw(filete).rounded_rectangle((x0, y0, x1, y1), radio, outline=60, width=3 * escala)
    lienzo.paste(Image.new('RGBA', (grande, grande), (72, 24, 144, 255)), (0, 0), ImageChops.multiply(filete, mascara))
    lienzo = lienzo.resize((lado, lado), Image.LANCZOS)
    alto = 600
    reducido = escudo.resize((round(escudo.width * alto / escudo.height), alto), Image.LANCZOS)
    lienzo.alpha_composite(reducido, ((lado - reducido.width) // 2, 100 + (824 - alto) // 2 + 4))
    return lienzo


def main():
    if len(sys.argv) != 2:
        raise SystemExit('uso: scripts/marca.py ruta/al/logotipo')
    logotipo = Image.open(sys.argv[1]).convert('RGBA')
    if logotipo.size != (1024, 1024):
        logotipo = logotipo.resize((1024, 1024), Image.LANCZOS)
    marca = RAIZ / 'marca'
    marca.mkdir(exist_ok=True)
    logotipo.save(marca / 'suaya-logotipo.png', optimize=True)
    escudo = emblema(logotipo)
    cuadrado(escudo, 12).save(marca / 'suaya-emblema.png', optimize=True)
    icono(escudo).save(marca / 'suaya-icono.png', optimize=True)
    cuadrado(escudo, 8).resize((160, 160), Image.LANCZOS).save(RAIZ / 'crates/suaya-api/panel/emblema.png', optimize=True)


if __name__ == '__main__':
    main()
