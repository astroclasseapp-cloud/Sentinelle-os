"""Moteur de rendu de Sentinelle OS : tout ce qui est « joli » est dessiné ici avec Pillow.

Pourquoi : Tk dessine sans anti-crénelage, sans dégradés, sans transparence ni coins arrondis. On dessine donc
nous-mêmes des images (supersampling 4×, dégradés, ombres, flou « verre dépoli ») que Tk n'a plus qu'à afficher.

Tout est mis en cache : une icône ou un panneau n'est calculé qu'une fois par taille.
"""

from __future__ import annotations

import functools
import math
import random

from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont

SS = 4  # facteur de supersampling


# ------------------------------------------------------------------------------------------ couleurs
def hex_rgb(color: str) -> tuple[int, int, int]:
    color = color.lstrip("#")
    return int(color[0:2], 16), int(color[2:4], 16), int(color[4:6], 16)


def mix(a: str, b: str, t: float) -> tuple[int, int, int]:
    ra, rb = hex_rgb(a), hex_rgb(b)
    return tuple(int(ra[i] + (rb[i] - ra[i]) * t) for i in range(3))  # type: ignore[return-value]


def gradient(size: tuple[int, int], top: str, bottom: str, horizontal: bool = False) -> Image.Image:
    """Dégradé linéaire lisse (vertical par défaut)."""
    w, h = size
    strip = Image.new("RGB", (1, h) if not horizontal else (w, 1))
    n = h if not horizontal else w
    strip.putdata([mix(top, bottom, i / max(1, n - 1)) for i in range(n)])
    return strip.resize((w, h), Image.BILINEAR)


def rounded_mask(size: tuple[int, int], radius: float) -> Image.Image:
    w, h = size
    big = Image.new("L", (w * SS, h * SS), 0)
    ImageDraw.Draw(big).rounded_rectangle((0, 0, w * SS - 1, h * SS - 1), radius=radius * SS, fill=255)
    return big.resize((w, h), Image.LANCZOS)


def add_shadow(image: Image.Image, blur: int = 12, offset: tuple[int, int] = (0, 4), opacity: int = 90, pad: int = 24) -> Image.Image:
    """Renvoie l'image posée sur une ombre douce (canevas agrandi de `pad` pixels de chaque côté)."""
    w, h = image.size
    canvas = Image.new("RGBA", (w + pad * 2, h + pad * 2), (0, 0, 0, 0))
    alpha = image.getchannel("A") if image.mode == "RGBA" else Image.new("L", image.size, 255)
    shadow = Image.new("RGBA", canvas.size, (0, 0, 0, 0))
    shadow.paste((0, 0, 0, opacity), (pad + offset[0], pad + offset[1]), alpha)
    canvas = Image.alpha_composite(canvas, shadow.filter(ImageFilter.GaussianBlur(blur)))
    canvas.alpha_composite(image if image.mode == "RGBA" else image.convert("RGBA"), (pad, pad))
    return canvas


# ------------------------------------------------------------------------------------------ fond d'écran
def wallpaper(width: int, height: int, style: str = "bloom", accent: str = "#0078d4") -> Image.Image:
    """Fonds d'écran lisses : « bloom » (pétales bleus façon Windows 11), « aurore », « nuit », « uni »."""
    palettes = {
        "bloom": ("#041a47", "#0b57c9", "#69b9ff"),
        "aurore": ("#0d0824", "#23306b", "#2fd6a6"),
        "nuit": ("#03040a", "#0c1226", "#1e2d55"),
    }
    if style not in palettes:
        return Image.new("RGB", (width, height), "#1f1f1f")
    dark, mid, light = palettes[style]
    small_w, small_h = max(480, width // 2), max(300, height // 2)
    base = gradient((small_w, small_h), dark, mid).convert("RGBA")
    # lueur d'arrière-plan
    haze = Image.new("RGBA", (small_w, small_h), (0, 0, 0, 0))
    ImageDraw.Draw(haze).ellipse((small_w * 0.18, small_h * 0.1, small_w * 0.82, small_h * 0.95), fill=mix(mid, light, 0.35) + (120,))
    base = Image.alpha_composite(base, haze.filter(ImageFilter.GaussianBlur(small_h * 0.12)))
    cx, cy = small_w * 0.5, small_h * 0.5
    petals = 6 if style == "bloom" else 5
    for ring, (length, width_p, t0, alpha) in enumerate(((0.46, 0.20, 0.25, 215), (0.36, 0.16, 0.5, 225), (0.25, 0.115, 0.78, 235))):
        for i in range(petals):
            angle = i * (2 * math.pi / petals) + ring * 0.52 + 0.2
            tone = mix(mid, light, t0 + (i % 2) * 0.08)
            petal = Image.new("RGBA", (small_w, small_h), tone + (0,))  # même teinte partout : le flou ne noircit pas les bords
            layer = ImageDraw.Draw(petal)
            pts = []
            for step in range(41):  # contour d'un pétale (goutte) de l'origine vers l'extrémité
                t = step / 40
                pts.append((t * small_h * length, math.sin(t * math.pi) ** 0.8 * small_h * width_p))
            pts += [(x, -y) for x, y in reversed(pts)]
            rot = [(cx + x * math.cos(angle) - y * math.sin(angle), cy + x * math.sin(angle) + y * math.cos(angle)) for x, y in pts]
            layer.polygon(rot, fill=tone + (alpha,))
            petal = petal.filter(ImageFilter.GaussianBlur(small_h * 0.012))
            base = Image.alpha_composite(base, petal)
    glow = Image.new("RGBA", (small_w, small_h), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse((cx - small_h * 0.09, cy - small_h * 0.09, cx + small_h * 0.09, cy + small_h * 0.09), fill=mix(light, "#ffffff", 0.7) + (230,))
    base = Image.alpha_composite(base, glow.filter(ImageFilter.GaussianBlur(small_h * 0.05)))
    image = base.convert("RGB")
    return image.resize((width, height), Image.LANCZOS)


# ------------------------------------------------------------------------------------------ verre dépoli
def acrylic(background: Image.Image, box: tuple[int, int, int, int], tint: str, strength: float = 0.78, radius: int = 12,
            border: str | None = "#ffffff", border_alpha: int = 28, blur: int = 22) -> Image.Image:
    """Panneau « Mica/Acrylique » : la zone du fond derrière `box`, floutée et teintée, aux coins arrondis."""
    x1, y1, x2, y2 = box
    w, h = x2 - x1, y2 - y1
    crop = background.crop((x1, y1, x2, y2)).convert("RGB").filter(ImageFilter.GaussianBlur(blur))
    tinted = Image.blend(crop, Image.new("RGB", (w, h), hex_rgb(tint)), strength)
    out = tinted.convert("RGBA")
    out.putalpha(rounded_mask((w, h), radius))
    if border:
        edge = Image.new("RGBA", (w * SS, h * SS), (0, 0, 0, 0))
        ImageDraw.Draw(edge).rounded_rectangle((0, 0, w * SS - 1, h * SS - 1), radius=radius * SS, outline=hex_rgb(border) + (border_alpha,), width=SS)
        out = Image.alpha_composite(out, edge.resize((w, h), Image.LANCZOS))
    return out


def solid_panel(size: tuple[int, int], color: str, radius: int = 8, border: str | None = None, border_alpha: int = 255) -> Image.Image:
    w, h = size
    big = Image.new("RGBA", (w * SS, h * SS), (0, 0, 0, 0))
    draw = ImageDraw.Draw(big)
    draw.rounded_rectangle((0, 0, w * SS - 1, h * SS - 1), radius=radius * SS, fill=hex_rgb(color) + (255,))
    if border:
        draw.rounded_rectangle((0, 0, w * SS - 1, h * SS - 1), radius=radius * SS, outline=hex_rgb(border) + (border_alpha,), width=SS)
    return big.resize((w, h), Image.LANCZOS)


# ------------------------------------------------------------------------------------------ icônes
class _Canvas:
    """Petit utilitaire de dessin en coordonnées 0..100, rendu en supersampling puis réduit."""

    def __init__(self, size: int) -> None:
        self.size = size
        self.px = size * SS
        self.img = Image.new("RGBA", (self.px, self.px), (0, 0, 0, 0))
        self.draw = ImageDraw.Draw(self.img)

    def u(self, v: float) -> float:
        return v * self.px / 100.0

    def box(self, *c: float) -> list[float]:
        return [self.u(v) for v in c]

    def round_rect(self, x1, y1, x2, y2, r, fill=None, outline=None, width=0) -> None:
        self.draw.rounded_rectangle(self.box(x1, y1, x2, y2), radius=self.u(r), fill=fill, outline=outline, width=int(self.u(width)) if width else 0)

    def gradient_round_rect(self, x1, y1, x2, y2, r, top: str, bottom: str) -> None:
        bx = [int(self.u(v)) for v in (x1, y1, x2, y2)]
        w, h = bx[2] - bx[0], bx[3] - bx[1]
        grad = gradient((w, h), top, bottom).convert("RGBA")
        mask = Image.new("L", (w, h), 0)
        ImageDraw.Draw(mask).rounded_rectangle((0, 0, w - 1, h - 1), radius=self.u(r), fill=255)
        self.img.paste(grad, (bx[0], bx[1]), mask)

    def ellipse(self, x1, y1, x2, y2, fill=None, outline=None, width=0) -> None:
        self.draw.ellipse(self.box(x1, y1, x2, y2), fill=fill, outline=outline, width=int(self.u(width)) if width else 0)

    def poly(self, points, fill) -> None:
        self.draw.polygon([self.u(v) for p in points for v in p], fill=fill)

    def line(self, points, fill, width=4) -> None:
        coords = [self.u(v) for p in points for v in p]
        self.draw.line(coords, fill=fill, width=max(1, int(self.u(width))), joint="curve")
        r = self.u(width) / 2
        for px, py in (points[0], points[-1]):
            self.draw.ellipse((self.u(px) - r, self.u(py) - r, self.u(px) + r, self.u(py) + r), fill=fill)

    def finish(self) -> Image.Image:
        return self.img.resize((self.size, self.size), Image.LANCZOS)


WHITE = (255, 255, 255, 255)


def _tile(c: _Canvas, top: str, bottom: str) -> None:
    c.gradient_round_rect(6, 6, 94, 94, 20, top, bottom)


def _icon_folder(c: _Canvas) -> None:
    c.round_rect(8, 20, 46, 44, 7, fill=(224, 164, 36, 255))
    c.gradient_round_rect(6, 30, 94, 84, 9, "#ffd866", "#f2a81d")
    c.round_rect(6, 30, 94, 40, 6, fill=(255, 226, 130, 120))


def _icon_notepad(c: _Canvas) -> None:
    _tile(c, "#5ab0ff", "#1e6fe0")
    c.round_rect(24, 20, 76, 80, 6, fill=(255, 255, 255, 255))
    for y in (34, 46, 58):
        c.line([(32, y), (68, y)], (120, 150, 200, 255), 3)


def _icon_calc(c: _Canvas) -> None:
    _tile(c, "#5a6a80", "#2d3747")
    c.round_rect(22, 18, 78, 36, 4, fill=(168, 230, 196, 255))
    for r in range(3):
        for k in range(3):
            c.round_rect(22 + k * 20, 44 + r * 16, 36 + k * 20, 56 + r * 16, 3, fill=(230, 236, 244, 255) if not (r == 2 and k == 2) else (255, 140, 66, 255))


def _icon_settings(c: _Canvas) -> None:
    _tile(c, "#8fa3bd", "#55687f")
    cx = cy = 50
    for i in range(8):
        a = i * math.pi / 4
        c.line([(cx + math.cos(a) * 22, cy + math.sin(a) * 22), (cx + math.cos(a) * 33, cy + math.sin(a) * 33)], WHITE, 9)
    c.ellipse(24, 24, 76, 76, fill=WHITE)
    c.ellipse(38, 38, 62, 62, fill=(85, 104, 127, 255))


def _icon_taskmgr(c: _Canvas) -> None:
    _tile(c, "#3fd28a", "#12935a")
    c.line([(20, 62), (36, 48), (50, 58), (66, 30), (80, 40)], WHITE, 6)


def _icon_terminal(c: _Canvas) -> None:
    c.gradient_round_rect(6, 12, 94, 88, 12, "#2c2c2c", "#101010")
    c.round_rect(6, 12, 94, 28, 10, fill=(60, 60, 60, 255))
    c.line([(24, 44), (40, 56), (24, 68)], (110, 231, 160, 255), 7)
    c.line([(48, 70), (72, 70)], WHITE, 7)


def _icon_paint(c: _Canvas) -> None:
    c.gradient_round_rect(10, 14, 92, 86, 36, "#ffb199", "#ef5b3f")
    for x, y, col in ((32, 38, (255, 214, 64, 255)), (56, 30, (86, 175, 255, 255)), (70, 52, (112, 224, 130, 255)), (40, 62, WHITE)):
        c.ellipse(x - 7, y - 7, x + 7, y + 7, fill=col)


def _icon_photos(c: _Canvas) -> None:
    c.gradient_round_rect(6, 16, 94, 84, 12, "#a98bf2", "#6a3bd8")
    c.ellipse(62, 28, 80, 46, fill=(255, 228, 110, 255))
    c.poly([(6, 84), (34, 46), (52, 68), (64, 55), (94, 84)], (225, 214, 255, 235))


def _icon_clock(c: _Canvas) -> None:
    c.gradient_round_rect(8, 8, 92, 92, 44, "#4d94ff", "#1f55c8")
    c.ellipse(16, 16, 84, 84, fill=WHITE)
    c.line([(50, 50), (50, 26)], (30, 40, 60, 255), 5)
    c.line([(50, 50), (68, 58)], (30, 40, 60, 255), 5)


def _icon_calendar(c: _Canvas) -> None:
    c.round_rect(10, 14, 90, 90, 10, fill=WHITE)
    c.gradient_round_rect(10, 14, 90, 38, 10, "#ff6b6b", "#d7263d")
    c.round_rect(10, 28, 90, 38, 0, fill=(215, 38, 61, 255))
    for r in range(2):
        for k in range(4):
            c.ellipse(20 + k * 16, 50 + r * 16, 28 + k * 16, 58 + r * 16, fill=(188, 198, 212, 255))


def _icon_snip(c: _Canvas) -> None:
    _tile(c, "#34c8de", "#0f8ca3")
    for p in ((26, 36, 26, 26, 36, 26), (64, 26, 74, 26, 74, 36), (26, 64, 26, 74, 36, 74), (74, 64, 74, 74, 64, 74)):
        c.line([(p[0], p[1]), (p[2], p[3]), (p[4], p[5])], WHITE, 5)
    c.ellipse(44, 44, 56, 56, fill=WHITE)


def _icon_browser(c: _Canvas) -> None:
    c.gradient_round_rect(6, 6, 94, 94, 44, "#48b3ff", "#1166d6")
    c.ellipse(14, 14, 86, 86, outline=WHITE, width=3)
    c.ellipse(34, 14, 66, 86, outline=WHITE, width=3)
    c.line([(14, 50), (86, 50)], WHITE, 3)
    c.line([(22, 32), (78, 32)], WHITE, 3)
    c.line([(22, 68), (78, 68)], WHITE, 3)


def _icon_shield(c: _Canvas) -> None:
    c.poly([(50, 6), (86, 18), (86, 52), (50, 94), (14, 52), (14, 18)], (20, 98, 216, 255))
    c.poly([(50, 6), (86, 18), (86, 52), (50, 94)], (11, 77, 180, 255))
    c.line([(32, 50), (45, 63), (69, 36)], WHITE, 7)


def _icon_code(c: _Canvas) -> None:
    _tile(c, "#2fa4f2", "#0a5fa8")
    c.line([(38, 32), (20, 50), (38, 68)], WHITE, 7)
    c.line([(62, 32), (80, 50), (62, 68)], WHITE, 7)
    c.line([(55, 26), (45, 74)], (210, 235, 255, 255), 6)


def _icon_installer(c: _Canvas) -> None:
    _tile(c, "#ffab40", "#e8710a")
    c.line([(50, 22), (50, 56)], WHITE, 8)
    c.line([(34, 44), (50, 60), (66, 44)], WHITE, 8)
    c.line([(26, 74), (74, 74)], WHITE, 7)


def _icon_disk(c: _Canvas) -> None:
    c.gradient_round_rect(6, 30, 94, 74, 12, "#aab6c6", "#6f7e92")
    c.ellipse(74, 48, 84, 58, fill=(110, 231, 160, 255))
    c.line([(18, 60), (50, 60)], (60, 72, 90, 255), 4)


def _icon_trash(c: _Canvas) -> None:
    c.gradient_round_rect(24, 30, 76, 90, 8, "#c4ced9", "#7c8998")
    c.round_rect(18, 20, 82, 30, 4, fill=(214, 222, 232, 255))
    c.round_rect(40, 10, 60, 20, 4, fill=(214, 222, 232, 255))
    for x in (38, 50, 62):
        c.line([(x, 40), (x, 78)], (92, 104, 120, 255), 4)


def _icon_pc(c: _Canvas) -> None:
    c.gradient_round_rect(8, 14, 92, 66, 8, "#58b0ff", "#1d6fe0")
    c.round_rect(14, 20, 86, 60, 4, fill=(220, 240, 255, 60))
    c.round_rect(42, 66, 58, 78, 0, fill=(120, 140, 165, 255))
    c.round_rect(26, 78, 74, 86, 4, fill=(150, 168, 190, 255))


def _icon_media(c: _Canvas) -> None:
    c.gradient_round_rect(6, 6, 94, 94, 44, "#ff6a9c", "#c4165a")
    c.poly([(40, 28), (40, 72), (74, 50)], WHITE)


def _icon_office(c: _Canvas) -> None:
    _tile(c, "#ff8a4c", "#d4400a")
    c.line([(28, 30), (38, 70), (50, 42), (62, 70), (72, 30)], WHITE, 7)


def _icon_network(c: _Canvas) -> None:
    _tile(c, "#47c46a", "#1f8a3d")
    c.ellipse(22, 22, 78, 78, outline=WHITE, width=4)
    c.ellipse(38, 22, 62, 78, outline=WHITE, width=4)
    c.line([(22, 50), (78, 50)], WHITE, 4)


def _icon_updates(c: _Canvas) -> None:
    _tile(c, "#4d9bff", "#1b56c9")
    c.ellipse(24, 24, 76, 76, outline=WHITE, width=7)
    c.poly([(70, 18), (84, 40), (58, 40)], WHITE)


_ICONS = {
    "folder": _icon_folder, "notepad": _icon_notepad, "file": _icon_notepad, "calc": _icon_calc, "settings": _icon_settings,
    "taskmgr": _icon_taskmgr, "terminal": _icon_terminal, "paint": _icon_paint, "photos": _icon_photos, "clock": _icon_clock,
    "calendar": _icon_calendar, "snip": _icon_snip, "browser": _icon_browser, "shield": _icon_shield, "security": _icon_shield,
    "code": _icon_code, "installer": _icon_installer, "disk": _icon_disk, "trash": _icon_trash, "pc": _icon_pc, "media": _icon_media,
    "office": _icon_office, "network": _icon_updates if False else _icon_network, "updates": _icon_updates,
}


def _icon_notes(c: _Canvas) -> None:
    c.gradient_round_rect(8, 8, 92, 92, 10, "#ffe27a", "#f2b705")
    for y in (36, 50, 64):
        c.line([(24, y), (76, y)], (150, 110, 0, 255), 3)
    c.poly([(70, 92), (92, 70), (92, 92)], (214, 160, 0, 255))


def _icon_todo(c: _Canvas) -> None:
    _tile(c, "#5b8cff", "#2a4fd6")
    c.line([(26, 52), (42, 68), (74, 32)], WHITE, 9)


def _icon_weather(c: _Canvas) -> None:
    c.gradient_round_rect(6, 6, 94, 94, 20, "#6cc4ff", "#2a8be0")
    c.ellipse(52, 18, 82, 48, fill=(255, 214, 64, 255))
    c.ellipse(16, 44, 56, 76, fill=WHITE)
    c.ellipse(34, 36, 74, 76, fill=WHITE)
    c.round_rect(16, 56, 74, 78, 11, fill=WHITE)


def _icon_devmgr(c: _Canvas) -> None:
    _tile(c, "#7b8798", "#444f61")
    c.round_rect(26, 26, 74, 74, 6, fill=(220, 230, 245, 255))
    for p in (36, 50, 64):
        c.line([(p, 14), (p, 26)], WHITE, 4)
        c.line([(p, 74), (p, 86)], WHITE, 4)
        c.line([(14, p), (26, p)], WHITE, 4)
        c.line([(74, p), (86, p)], WHITE, 4)


def _icon_eventlog(c: _Canvas) -> None:
    _tile(c, "#e0645a", "#a8281f")
    c.round_rect(24, 18, 76, 82, 5, fill=WHITE)
    c.ellipse(40, 28, 60, 48, fill=(224, 100, 90, 255))
    c.line([(50, 32), (50, 40)], WHITE, 3)
    for y in (58, 70):
        c.line([(32, y), (68, y)], (150, 160, 175, 255), 3)


def _icon_sysinfo(c: _Canvas) -> None:
    _tile(c, "#3aa0a8", "#17636b")
    c.ellipse(22, 22, 78, 78, fill=WHITE)
    c.line([(50, 46), (50, 66)], (23, 99, 107, 255), 7)
    c.ellipse(45, 30, 55, 40, fill=(23, 99, 107, 255))


def _icon_recorder(c: _Canvas) -> None:
    _tile(c, "#e5484d", "#a3191e")
    c.round_rect(40, 20, 60, 58, 10, fill=WHITE)
    c.draw.arc(c.box(30, 36, 70, 74), 0, 180, fill=WHITE, width=int(c.u(5)))
    c.line([(50, 72), (50, 84)], WHITE, 5)


def _icon_pdf(c: _Canvas) -> None:
    c.round_rect(20, 8, 80, 92, 7, fill=WHITE)
    c.round_rect(26, 52, 74, 72, 4, fill=(214, 40, 57, 255))
    for y in (24, 36):
        c.line([(30, y), (70, y)], (160, 170, 185, 255), 3)
    c.draw.text((c.u(50), c.u(62)), "PDF", fill=WHITE, font=_font(int(c.u(13)), bold=True), anchor="mm")


def _icon_mail(c: _Canvas) -> None:
    _tile(c, "#4aa8ff", "#1560c4")
    c.round_rect(20, 28, 80, 72, 5, fill=WHITE)
    c.line([(22, 32), (50, 54), (78, 32)], (21, 96, 196, 255), 4)


def _icon_maps(c: _Canvas) -> None:
    _tile(c, "#5bc97a", "#1f8a47")
    c.poly([(50, 80), (30, 46), (70, 46)], (233, 70, 70, 255))
    c.ellipse(30, 24, 70, 62, fill=(233, 70, 70, 255))
    c.ellipse(42, 36, 58, 52, fill=WHITE)


def _icon_store(c: _Canvas) -> None:
    _tile(c, "#3d83f2", "#1646b8")
    c.round_rect(24, 36, 76, 78, 6, fill=WHITE)
    c.draw.arc(c.box(36, 18, 64, 52), 180, 360, fill=WHITE, width=int(c.u(5)))
    for k, col in enumerate(((242, 80, 34), (127, 186, 0), (0, 164, 239), (255, 185, 0))):
        c.round_rect(36 + (k % 2) * 15, 46 + (k // 2) * 15, 36 + (k % 2) * 15 + 12, 46 + (k // 2) * 15 + 12, 1, fill=col + (255,))


def _icon_magnifier(c: _Canvas) -> None:
    _tile(c, "#6f7ce8", "#3a45b8")
    c.ellipse(24, 22, 64, 62, outline=WHITE, width=6)
    c.line([(58, 56), (78, 78)], WHITE, 8)
    c.line([(36, 42), (52, 42)], WHITE, 4)
    c.line([(44, 34), (44, 50)], WHITE, 4)


def _icon_files_zip(c: _Canvas) -> None:
    c.gradient_round_rect(6, 30, 94, 84, 9, "#ffd866", "#f2a81d")
    c.round_rect(42, 30, 58, 84, 0, fill=(120, 100, 40, 255))


_ICONS.update({"notes": _icon_notes, "todo": _icon_todo, "weather": _icon_weather, "devmgr": _icon_devmgr, "eventlog": _icon_eventlog,
               "sysinfo": _icon_sysinfo, "recorder": _icon_recorder, "pdf": _icon_pdf, "mail": _icon_mail, "maps": _icon_maps,
               "store": _icon_store, "magnifier": _icon_magnifier, "zip": _icon_files_zip})


def _icon_bluetooth(c: _Canvas) -> None:
    _tile(c, "#4aa3ff", "#1a5fd0")
    c.line([(32, 36), (68, 64), (50, 80), (50, 20), (68, 36), (32, 64)], WHITE, 6)


def _icon_wifi(c: _Canvas) -> None:
    _tile(c, "#3cb4e5", "#176fa8")
    c.ellipse(14, 40, 86, 112, outline=WHITE, width=5)
    c.ellipse(30, 54, 70, 94, outline=WHITE, width=5)
    c.ellipse(44, 70, 56, 82, fill=WHITE)
    c.poly([(0, 0), (100, 0), (100, 28), (0, 28)], (0, 0, 0, 0))


def _icon_user(c: _Canvas) -> None:
    _tile(c, "#6e8bff", "#3a4fc7")
    c.ellipse(36, 22, 64, 50, fill=WHITE)
    c.ellipse(22, 56, 78, 112, fill=WHITE)


def _icon_language(c: _Canvas) -> None:
    _tile(c, "#9a7bff", "#5a3bc7")
    c.line([(26, 30), (58, 30)], WHITE, 5)
    c.line([(42, 22), (42, 30)], WHITE, 5)
    c.line([(32, 30), (48, 56)], WHITE, 5)
    c.line([(54, 30), (34, 58)], WHITE, 5)
    c.line([(58, 76), (68, 46), (78, 76)], WHITE, 5)


def _icon_access(c: _Canvas) -> None:
    _tile(c, "#34c7b4", "#168072")
    c.ellipse(42, 18, 58, 34, fill=WHITE)
    c.line([(26, 40), (74, 40)], WHITE, 6)
    c.line([(50, 40), (50, 62)], WHITE, 6)
    c.line([(50, 62), (36, 84)], WHITE, 6)
    c.line([(50, 62), (64, 84)], WHITE, 6)


def _icon_privacy(c: _Canvas) -> None:
    _tile(c, "#5b6b86", "#2c3750")
    c.round_rect(30, 46, 70, 82, 6, fill=WHITE)
    c.ellipse(36, 22, 64, 62, outline=WHITE, width=6)
    c.ellipse(46, 56, 54, 64, fill=(44, 55, 80, 255))


def _icon_personalize(c: _Canvas) -> None:
    _tile(c, "#ff9a5a", "#d9482f")
    c.poly([(26, 74), (56, 30), (70, 40), (40, 80)], WHITE)
    c.ellipse(60, 20, 80, 40, fill=WHITE)
    c.line([(24, 82), (46, 84)], WHITE, 5)


def _icon_apps(c: _Canvas) -> None:
    _tile(c, "#6aa0ff", "#2e5fc9")
    for x in (24, 54):
        for y in (24, 54):
            c.round_rect(x, y, x + 22, y + 22, 5, fill=WHITE)


_ICONS.update({"bluetooth": _icon_bluetooth, "wifi": _icon_wifi, "user": _icon_user, "language": _icon_language, "access": _icon_access,
               "privacy": _icon_privacy, "personalize": _icon_personalize, "apps": _icon_apps})


@functools.lru_cache(maxsize=256)
def icon(name: str, size: int = 48) -> Image.Image:
    """Icône anti-crénelée `name` de `size` × `size` pixels (RGBA, fond transparent)."""
    c = _Canvas(size)
    painter = _ICONS.get(name)
    if painter is None:
        _tile(c, "#7f8fa8", "#4c5a70")
        font = _font(int(c.px * 0.42), bold=True)
        c.draw.text((c.px / 2, c.px / 2), (name[:1] or "?").upper(), fill=WHITE, font=font, anchor="mm")
    else:
        painter(c)
    return c.finish()


def icon_with_shadow(name: str, size: int = 48) -> Image.Image:
    return add_shadow(icon(name, size), blur=max(2, size // 14), offset=(0, max(1, size // 24)), opacity=80, pad=max(4, size // 6))


@functools.lru_cache(maxsize=32)
def _font(px: int, bold: bool = False):
    for path in ("/usr/share/fonts/truetype/noto/NotoSans-%s.ttf" % ("Bold" if bold else "Regular"),
                 "/usr/share/fonts/truetype/dejavu/DejaVuSans%s.ttf" % ("-Bold" if bold else ""),
                 "/usr/share/fonts/truetype/liberation2/LiberationSans-%s.ttf" % ("Bold" if bold else "Regular")):
        try:
            return ImageFont.truetype(path, px)
        except OSError:
            continue
    return ImageFont.load_default()


# ------------------------------------------------------------------------------------------ éléments d'interface
def start_logo(size: int = 28, color: str = "#0078d4") -> Image.Image:
    """Logo du menu Démarrer : quatre carrés arrondis."""
    c = _Canvas(size)
    rgb = hex_rgb(color) + (255,)
    for x, y in ((14, 14), (52, 14), (14, 52), (52, 52)):
        c.round_rect(x, y, x + 34, y + 34, 5, fill=rgb)
    return c.finish()


def search_glyph(size: int = 28, color: str = "#ffffff") -> Image.Image:
    c = _Canvas(size)
    rgb = hex_rgb(color) + (255,)
    c.ellipse(16, 14, 62, 60, outline=rgb, width=8)
    c.line([(56, 54), (84, 82)], rgb, 9)
    return c.finish()


def glyph(kind: str, size: int = 24, color: str = "#ffffff") -> Image.Image:
    """Petits symboles de la zone de notification : wifi, volume, batterie, chevron, alimentation."""
    c = _Canvas(size)
    rgb = hex_rgb(color) + (255,)
    if kind == "wifi":
        for r in (16, 30, 44):
            c.draw.arc(c.box(50 - r, 80 - r, 50 + r, 80 + r), 225, 315, fill=rgb, width=max(2, int(c.u(7))))
        c.ellipse(44, 74, 56, 86, fill=rgb)
    elif kind == "volume":
        c.poly([(14, 38), (34, 38), (56, 18), (56, 82), (34, 62), (14, 62)], rgb)
        c.draw.arc(c.box(46, 32, 76, 68), 300, 60, fill=rgb, width=max(2, int(c.u(7))))
        c.draw.arc(c.box(46, 20, 90, 80), 300, 60, fill=rgb, width=max(2, int(c.u(7))))
    elif kind == "battery":
        c.round_rect(8, 30, 84, 70, 8, outline=rgb, width=5)
        c.round_rect(86, 42, 94, 58, 3, fill=rgb)
        c.round_rect(15, 37, 66, 63, 4, fill=(108, 203, 95, 255))
    elif kind == "chevron":
        c.line([(30, 60), (50, 40), (70, 60)], rgb, 9)
    elif kind == "power":
        c.draw.arc(c.box(22, 24, 78, 80), 300, 240, fill=rgb, width=max(2, int(c.u(8))))
        c.line([(50, 14), (50, 48)], rgb, 8)
    elif kind == "bell":
        c.poly([(50, 14), (72, 30), (74, 62), (84, 74), (16, 74), (26, 62), (28, 30)], rgb)
        c.ellipse(42, 76, 58, 90, fill=rgb)
    return c.finish()


def circle_badge(size: int, fill: str) -> Image.Image:
    c = _Canvas(size)
    c.ellipse(0, 0, 100, 100, fill=hex_rgb(fill) + (255,))
    return c.finish()


def overlay(size: tuple[int, int], radius: int, rgba: tuple[int, int, int, int]) -> Image.Image:
    """Rectangle arrondi translucide (survol, cartes, champs de recherche)."""
    w, h = size
    big = Image.new("RGBA", (w * SS, h * SS), rgba[:3] + (0,))
    ImageDraw.Draw(big).rounded_rectangle((0, 0, w * SS - 1, h * SS - 1), radius=radius * SS, fill=rgba)
    return big.resize((w, h), Image.LANCZOS)


def over_background(panel: Image.Image, background: Image.Image, origin: tuple[int, int]) -> Image.Image:
    """Pose un panneau RGBA sur la portion du fond située à `origin` : résultat opaque (Tk n'a pas d'alpha par fenêtre)."""
    x, y = origin
    base = background.crop((x, y, x + panel.width, y + panel.height)).convert("RGBA")
    return Image.alpha_composite(base, panel)


def text_size(text: str, px: int, bold: bool = False) -> tuple[int, int]:
    box = _font(px, bold).getbbox(text or " ")
    return box[2] - box[0], box[3] - box[1]


@functools.lru_cache(maxsize=16)
def switch(on: bool, accent: str = "#0078d4", off_color: str = "#8a8a8a", size: tuple[int, int] = (44, 22)) -> Image.Image:
    """Interrupteur façon Windows 11 (pastille ronde sur piste arrondie)."""
    w, h = size
    big = Image.new("RGBA", (w * SS, h * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(big)
    if on:
        d.rounded_rectangle((0, 0, w * SS - 1, h * SS - 1), radius=h * SS // 2, fill=hex_rgb(accent) + (255,))
        cx = w * SS - h * SS // 2
        d.ellipse((cx - h * SS * 0.25, h * SS * 0.25, cx + h * SS * 0.25, h * SS * 0.75), fill=(255, 255, 255, 255))
    else:
        d.rounded_rectangle((SS, SS, w * SS - SS - 1, h * SS - SS - 1), radius=h * SS // 2, outline=hex_rgb(off_color) + (255,), width=2 * SS)
        cx = h * SS // 2
        d.ellipse((cx - h * SS * 0.2, h * SS * 0.3, cx + h * SS * 0.2, h * SS * 0.7), fill=hex_rgb(off_color) + (255,))
    return big.resize((w, h), Image.LANCZOS)


def shade_hex(color: str, factor: float) -> str:
    """Éclaircit (>1) ou assombrit (<1) une couleur #rrggbb."""
    r, g, b = hex_rgb(color)
    if factor >= 1:
        r, g, b = (int(c + (255 - c) * (factor - 1)) for c in (r, g, b))
    else:
        r, g, b = (int(c * factor) for c in (r, g, b))
    return "#%02x%02x%02x" % (min(r, 255), min(g, 255), min(b, 255))
