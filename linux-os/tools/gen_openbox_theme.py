#!/usr/bin/env python3
"""Génère les glyphes (XBM 1 bit) des boutons de fenêtre du thème Openbox « Sentinelle-Win11 » :
réduire, agrandir, restaurer, fermer. Lancé à la construction de l'image (Pillow requis)."""

import sys
from pathlib import Path

from PIL import Image, ImageDraw

SIZE = 12


def canvas() -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("1", (SIZE, SIZE), 0)
    return img, ImageDraw.Draw(img)


def save(img: Image.Image, path: Path) -> None:
    img.save(path, format="XBM")


def build(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    img, d = canvas()
    d.line((1, 6, 10, 6), fill=1)
    save(img, out / "iconify.xbm")
    img, d = canvas()
    d.rectangle((1, 1, 10, 10), outline=1)
    save(img, out / "max.xbm")
    img, d = canvas()
    d.rectangle((3, 1, 10, 8), outline=1)
    d.rectangle((1, 3, 8, 10), outline=1, fill=0)
    save(img, out / "max_toggled.xbm")
    img, d = canvas()
    d.line((1, 1, 10, 10), fill=1)
    d.line((1, 10, 10, 1), fill=1)
    save(img, out / "close.xbm")
    img, d = canvas()
    d.line((1, 2, 10, 2), fill=1)
    save(img, out / "shade.xbm")
    img, d = canvas()
    d.rectangle((3, 3, 8, 8), fill=1)
    save(img, out / "desk.xbm")


if __name__ == "__main__":
    build(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("openbox-3"))
