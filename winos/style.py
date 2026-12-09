"""Apparence « Windows 11 » : palettes claire/sombre, polices, icônes dessinées en code, styles ttk.

Aucune image externe : chaque icône est dessinée avec des formes Tk (Canvas), donc rien à télécharger
et tout reste net à toutes les tailles.
"""

from __future__ import annotations

import json
import os
import tkinter as tk
from pathlib import Path
from tkinter import font as tkfont
from tkinter import ttk

CONFIG_DIR = Path(os.environ.get("SENTINELLE_CONFIG", Path.home() / ".config" / "sentinelle"))
CONFIG_FILE = CONFIG_DIR / "shell.json"

DEFAULTS = {
    "app_theme": "win11",    # apparence de l'antivirus : "win11" ou "hacker"
    "oobe_done": False,      # première configuration terminée
    "keyboard": "fr",
    "password_hash": "",
    "auto_update": True,     # vérifier les mises à jour en arrière-plan
    "update_notified": "",
    "shell": "windows",       # "windows" (par défaut) ou "hacker" (thème Sentinelle noir/blanc/bleu)
    "mode": "dark",           # "dark" ou "light"
    "accent": "#0078d4",
    "wallpaper": "bloom",     # bloom | aurore | nuit | uni
    "taskbar_center": True,
    "pinned": ["explorer", "browser", "code", "notepad", "terminal", "sentinelle", "settings"],
    "language": "fr",
    "keyboard": "fr",
    "notifications": True,     # afficher les bannières de notification
    "text_scale": 1.0,         # accessibilité : taille du texte (1.0 = normal)
    "high_contrast": False,    # accessibilité : thème à contraste élevé
    "timezone": "Europe/Paris",
    "wallpaper_file": "",      # image personnalisée (chemin) ; utilisée si wallpaper == "image"
    "username": "Robin",
    "mouse_speed": 0.0,        # -1.0 .. 1.0
    "natural_scroll": False,
    "weather_city": "Paris",
    "dpms_minutes": 10,        # extinction de l'écran (0 = jamais)
}

PALETTES = {
    "dark": {
        "bg": "#202020", "surface": "#2c2c2c", "surface2": "#383838", "taskbar": "#1b1b1b", "menu": "#262626",
        "text": "#ffffff", "sub": "#b9b9b9", "border": "#454545", "hover": "#3a3a3a", "pressed": "#2f2f2f",
        "input": "#323232", "danger": "#ff6b6b", "ok": "#6ccb5f", "warn": "#fce100",
    },
    "contrast": {
        "bg": "#000000", "surface": "#000000", "surface2": "#1a1a1a", "taskbar": "#000000", "menu": "#000000",
        "text": "#ffffff", "sub": "#ffff00", "border": "#ffffff", "hover": "#3f3f3f", "pressed": "#5a5a5a",
        "input": "#000000", "danger": "#ff5555", "ok": "#00ff00", "warn": "#ffff00",
    },
    "light": {
        "bg": "#f3f3f3", "surface": "#ffffff", "surface2": "#ececec", "taskbar": "#e9ecf2", "menu": "#f6f6f6",
        "text": "#1a1a1a", "sub": "#5f5f5f", "border": "#d1d1d1", "hover": "#e6e6e6", "pressed": "#dadada",
        "input": "#ffffff", "danger": "#c42b1c", "ok": "#0f7b0f", "warn": "#9d5d00",
    },
}


def load_config() -> dict:
    data = dict(DEFAULTS)
    try:
        loaded = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            data.update({k: v for k, v in loaded.items() if k in DEFAULTS})
    except (OSError, ValueError):
        pass
    return data


def save_config(data: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    temp = CONFIG_FILE.with_suffix(".tmp")
    temp.write_text(json.dumps({k: data.get(k, v) for k, v in DEFAULTS.items()}, indent=2, ensure_ascii=False),
                    encoding="utf-8")
    temp.replace(CONFIG_FILE)


def shade(color: str, factor: float) -> str:
    """Éclaircit (factor>1) ou assombrit (factor<1) une couleur #rrggbb."""
    color = color.lstrip("#")
    red, green, blue = (int(color[i:i + 2], 16) for i in (0, 2, 4))
    if factor >= 1:
        mix = factor - 1
        red, green, blue = (int(c + (255 - c) * mix) for c in (red, green, blue))
    else:
        red, green, blue = (int(c * factor) for c in (red, green, blue))
    return "#%02x%02x%02x" % (min(red, 255), min(green, 255), min(blue, 255))


class Theme:
    """Palette courante + polices. Une instance par processus ; les applis la créent via Theme.current()."""

    _instance: "Theme | None" = None

    def __init__(self, config: dict | None = None) -> None:
        self.config = config or load_config()
        self.mode = self.config.get("mode", "dark") if self.config.get("mode") in PALETTES else "dark"
        if self.config.get("high_contrast"):
            self.mode = "contrast"
        self.colors = dict(PALETTES[self.mode])
        self.accent = self.config.get("accent", DEFAULTS["accent"])
        self.fonts: dict[str, tuple] = {}

    @classmethod
    def current(cls) -> "Theme":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def __getitem__(self, key: str) -> str:
        return self.colors[key]

    def setup_fonts(self, root: tk.Misc) -> None:
        families = set(tkfont.families(root))
        family = next((f for f in ("Segoe UI", "Open Sans", "Noto Sans", "Ubuntu", "DejaVu Sans") if f in families),
                      "TkDefaultFont")
        mono = next((f for f in ("Cascadia Mono", "Consolas", "DejaVu Sans Mono", "Liberation Mono") if f in families),
                    "TkFixedFont")
        self.family, self.mono = family, mono
        try:
            k = max(0.8, min(2.0, float(self.config.get("text_scale", 1.0))))
        except (TypeError, ValueError):
            k = 1.0
        z = lambda n: max(6, round(n * k))  # noqa: E731
        self.fonts = {
            "body": (family, z(10)), "small": (family, z(9)), "bold": (family, z(10), "bold"),
            "title": (family, z(14), "bold"), "big": (family, z(22)), "huge": (family, z(40)),
            "mono": (mono, z(10)), "icon": (family, z(16)),
        }
        default = tkfont.nametofont("TkDefaultFont")
        default.configure(family=family, size=z(10))
        tkfont.nametofont("TkTextFont").configure(family=family, size=z(10))
        tkfont.nametofont("TkFixedFont").configure(family=mono, size=z(10))
        tkfont.nametofont("TkMenuFont").configure(family=family, size=z(10))

    def style_ttk(self, root: tk.Misc) -> ttk.Style:
        c = self.colors
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", background=c["bg"], foreground=c["text"], fieldbackground=c["input"],
                        bordercolor=c["border"], lightcolor=c["bg"], darkcolor=c["bg"], troughcolor=c["surface2"],
                        focuscolor=self.accent, font=self.fonts.get("body"))
        style.configure("TFrame", background=c["bg"])
        style.configure("Card.TFrame", background=c["surface"])
        style.configure("TLabel", background=c["bg"], foreground=c["text"])
        style.configure("Sub.TLabel", foreground=c["sub"])
        style.configure("TButton", background=c["surface2"], foreground=c["text"], bordercolor=c["border"],
                        padding=(14, 6), relief="flat")
        style.map("TButton", background=[("active", c["hover"]), ("pressed", c["pressed"])])
        style.configure("Accent.TButton", background=self.accent, foreground="#ffffff", bordercolor=self.accent)
        style.map("Accent.TButton", background=[("active", shade(self.accent, 1.15)), ("pressed", shade(self.accent, 0.85))])
        style.configure("TEntry", fieldbackground=c["input"], foreground=c["text"], insertcolor=c["text"], padding=5)
        style.configure("TCombobox", fieldbackground=c["input"], background=c["surface2"], foreground=c["text"],
                        arrowcolor=c["text"], padding=4)
        style.map("TCombobox", fieldbackground=[("readonly", c["input"])], foreground=[("readonly", c["text"])])
        style.configure("TCheckbutton", background=c["bg"], foreground=c["text"])
        style.configure("TRadiobutton", background=c["bg"], foreground=c["text"])
        style.map("TCheckbutton", background=[("active", c["bg"])])
        style.configure("Treeview", background=c["surface"], fieldbackground=c["surface"], foreground=c["text"],
                        rowheight=28, borderwidth=0)
        style.map("Treeview", background=[("selected", shade(self.accent, 0.8))], foreground=[("selected", "#ffffff")])
        style.configure("Treeview.Heading", background=c["surface2"], foreground=c["sub"], relief="flat", padding=6)
        style.configure("TNotebook", background=c["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", background=c["surface2"], foreground=c["sub"], padding=(14, 6))
        style.map("TNotebook.Tab", background=[("selected", c["surface"])], foreground=[("selected", c["text"])])
        style.configure("Horizontal.TProgressbar", background=self.accent, troughcolor=c["surface2"], borderwidth=0)
        style.configure("Vertical.TScrollbar", background=c["surface2"], troughcolor=c["bg"], bordercolor=c["bg"],
                        arrowcolor=c["sub"], relief="flat")
        style.configure("Horizontal.TScrollbar", background=c["surface2"], troughcolor=c["bg"], bordercolor=c["bg"],
                        arrowcolor=c["sub"], relief="flat")
        style.configure("TPanedwindow", background=c["bg"])
        root.configure(background=c["bg"])
        root.option_add("*Menu.background", c["menu"])
        root.option_add("*Menu.foreground", c["text"])
        root.option_add("*Menu.activeBackground", self.accent)
        root.option_add("*Menu.activeForeground", "#ffffff")
        root.option_add("*Menu.borderWidth", 0)
        root.option_add("*Menu.relief", "flat")
        root.option_add("*TCombobox*Listbox.background", c["input"])
        root.option_add("*TCombobox*Listbox.foreground", c["text"])
        root.option_add("*TCombobox*Listbox.selectBackground", self.accent)
        return style


def _french_dialogs(root: tk.Misc) -> None:
    """Boutons Oui/Non/Annuler/OK dans les boîtes de dialogue Tk (messagebox)."""
    for key, text in (("Yes", "Oui"), ("No", "Non"), ("Cancel", "Annuler"), ("Retry", "Réessayer"), ("Abort", "Abandonner"), ("Ignore", "Ignorer")):
        try:
            root.tk.call("option", "add", "*Dialog.msg.font", "TkDefaultFont")
            root.tk.call("::msgcat::mcset", "fr", key, text)
        except tk.TclError:
            pass
    try:
        root.tk.call("::msgcat::mclocale", "fr")
    except tk.TclError:
        pass


def init_app(root: tk.Misc, title: str = "") -> Theme:
    """À appeler au début de chaque application : polices, styles et titre."""
    theme = Theme.current()
    theme.setup_fonts(root)
    theme.style_ttk(root)
    _french_dialogs(root)
    if title and isinstance(root, (tk.Tk, tk.Toplevel)):
        root.title(title)
    return theme


# ---------------------------------------------------------------------------------------------- icônes
ICON_COLORS = {
    "folder": "#f7c948", "notepad": "#3b9bff", "calc": "#4d5a6b", "settings": "#7d8fa3", "taskmgr": "#1fa971",
    "terminal": "#1b1b1b", "paint": "#ef6a4e", "photos": "#8f5ce6", "clock": "#2b6cdf", "calendar": "#e5484d",
    "snip": "#17a2b8", "browser": "#1d9bf0", "shield": "#0b5ed7", "code": "#007acc", "installer": "#f08c00",
    "disk": "#8a97a8", "trash": "#6e7b8b", "pc": "#4aa3ff", "file": "#d7dde6", "office": "#d9480f", "media": "#e0316b",
    "security": "#0b5ed7", "network": "#2f9e44",
}


def rounded_rectangle(canvas: tk.Canvas, x1: float, y1: float, x2: float, y2: float, radius: float, **options) -> int:
    points = [x1 + radius, y1, x2 - radius, y1, x2, y1, x2, y1 + radius, x2, y2 - radius, x2, y2, x2 - radius, y2,
              x1 + radius, y2, x1, y2, x1, y2 - radius, x1, y1 + radius, x1, y1]
    return canvas.create_polygon(points, smooth=True, **options)


def draw_icon(canvas: tk.Canvas, name: str, cx: float, cy: float, size: int = 40, tag: str = "") -> None:
    """Dessine l'icône `name` centrée en (cx, cy), dans un carré de `size` pixels."""
    s = size
    x1, y1, x2, y2 = cx - s / 2, cy - s / 2, cx + s / 2, cy + s / 2
    color = ICON_COLORS.get(name, "#6b7a90")
    t = (tag,) if tag else ()

    def line(*points, **kw):
        canvas.create_line(*points, tags=t, capstyle="round", joinstyle="round", **kw)

    def rect(a, b, c, d, **kw):
        canvas.create_rectangle(a, b, c, d, tags=t, **kw)

    def oval(a, b, c, d, **kw):
        canvas.create_oval(a, b, c, d, tags=t, **kw)

    w = max(2, int(s / 14))
    if name == "folder":
        rounded_rectangle(canvas, x1 + s * .06, y1 + s * .22, x2 - s * .06, y2 - s * .12, s * .06, fill=shade(color, .85), outline="", tags=t)
        rounded_rectangle(canvas, x1 + s * .06, y1 + s * .14, x1 + s * .42, y1 + s * .34, s * .05, fill=shade(color, .85), outline="", tags=t)
        rounded_rectangle(canvas, x1 + s * .06, y1 + s * .32, x2 - s * .06, y2 - s * .1, s * .06, fill=color, outline="", tags=t)
    elif name in ("notepad", "file"):
        rounded_rectangle(canvas, x1 + s * .18, y1 + s * .06, x2 - s * .18, y2 - s * .06, s * .06, fill="#ffffff" if name == "file" else color, outline="", tags=t)
        for i in range(4):
            yy = y1 + s * (.3 + i * .14)
            line(x1 + s * .3, yy, x2 - s * .3, yy, fill="#ffffff" if name == "notepad" else "#9aa7b8", width=max(1, w - 1))
    elif name == "calc":
        rounded_rectangle(canvas, x1 + s * .14, y1 + s * .06, x2 - s * .14, y2 - s * .06, s * .08, fill=color, outline="", tags=t)
        rect(x1 + s * .24, y1 + s * .16, x2 - s * .24, y1 + s * .34, fill="#9fe3c0", outline="")
        for row in range(3):
            for col in range(3):
                oval(x1 + s * (.26 + col * .18), y1 + s * (.44 + row * .15), x1 + s * (.34 + col * .18), y1 + s * (.52 + row * .15), fill="#dfe6ee", outline="")
    elif name == "settings":
        oval(x1 + s * .14, y1 + s * .14, x2 - s * .14, y2 - s * .14, fill=color, outline="")
        for k in range(8):
            import math
            angle = k * math.pi / 4
            line(cx + math.cos(angle) * s * .3, cy + math.sin(angle) * s * .3, cx + math.cos(angle) * s * .43, cy + math.sin(angle) * s * .43, fill=color, width=max(3, int(s / 9)))
        oval(cx - s * .13, cy - s * .13, cx + s * .13, cy + s * .13, fill="#f3f6fa", outline="")
    elif name == "taskmgr":
        rounded_rectangle(canvas, x1 + s * .08, y1 + s * .12, x2 - s * .08, y2 - s * .12, s * .08, fill=color, outline="", tags=t)
        line(x1 + s * .16, y1 + s * .62, x1 + s * .34, y1 + s * .5, x1 + s * .5, y1 + s * .6, x1 + s * .66, y1 + s * .3, x2 - s * .14, y1 + s * .42, fill="#ffffff", width=w)
    elif name == "terminal":
        rounded_rectangle(canvas, x1 + s * .06, y1 + s * .12, x2 - s * .06, y2 - s * .12, s * .08, fill=color, outline="#555555", tags=t)
        line(x1 + s * .2, y1 + s * .34, x1 + s * .36, y1 + s * .5, x1 + s * .2, y1 + s * .66, fill="#5fe0a0", width=w)
        line(x1 + s * .44, y1 + s * .68, x1 + s * .66, y1 + s * .68, fill="#ffffff", width=w)
    elif name == "paint":
        oval(x1 + s * .1, y1 + s * .1, x2 - s * .1, y2 - s * .1, fill=color, outline="")
        for fx, fy, fc in ((.32, .36, "#ffd43b"), (.55, .3, "#4dabf7"), (.66, .52, "#69db7c"), (.4, .62, "#ffffff")):
            oval(x1 + s * fx - s * .07, y1 + s * fy - s * .07, x1 + s * fx + s * .07, y1 + s * fy + s * .07, fill=fc, outline="")
    elif name == "photos":
        rounded_rectangle(canvas, x1 + s * .08, y1 + s * .16, x2 - s * .08, y2 - s * .16, s * .06, fill=color, outline="", tags=t)
        oval(x1 + s * .62, y1 + s * .26, x1 + s * .78, y1 + s * .42, fill="#ffe066", outline="")
        canvas.create_polygon(x1 + s * .08, y2 - s * .16, x1 + s * .34, y1 + s * .46, x1 + s * .5, y1 + s * .66, x1 + s * .62, y1 + s * .54, x2 - s * .08, y2 - s * .16, fill="#d0bfff", outline="", tags=t)
    elif name == "clock":
        oval(x1 + s * .1, y1 + s * .1, x2 - s * .1, y2 - s * .1, fill=color, outline="")
        oval(x1 + s * .16, y1 + s * .16, x2 - s * .16, y2 - s * .16, fill="#ffffff", outline="")
        line(cx, cy, cx, y1 + s * .26, fill="#1a1a1a", width=w)
        line(cx, cy, x2 - s * .26, cy + s * .08, fill="#1a1a1a", width=w)
    elif name == "calendar":
        rounded_rectangle(canvas, x1 + s * .1, y1 + s * .14, x2 - s * .1, y2 - s * .1, s * .08, fill="#ffffff", outline="", tags=t)
        rounded_rectangle(canvas, x1 + s * .1, y1 + s * .14, x2 - s * .1, y1 + s * .38, s * .08, fill=color, outline="", tags=t)
        rect(x1 + s * .1, y1 + s * .28, x2 - s * .1, y1 + s * .38, fill=color, outline="")
        for row in range(2):
            for col in range(3):
                oval(x1 + s * (.22 + col * .22), y1 + s * (.5 + row * .17), x1 + s * (.3 + col * .22), y1 + s * (.58 + row * .17), fill="#c7ced9", outline="")
    elif name == "snip":
        rounded_rectangle(canvas, x1 + s * .1, y1 + s * .16, x2 - s * .1, y2 - s * .16, s * .06, fill="", outline=color, width=w, tags=t)
        for ax, ay in ((.2, .26), (.8, .26), (.2, .74), (.8, .74)):
            oval(x1 + s * ax - w, y1 + s * ay - w, x1 + s * ax + w, y1 + s * ay + w, fill=color, outline="")
        line(x1 + s * .34, y1 + s * .5, x2 - s * .34, y1 + s * .5, fill=color, width=w)
    elif name == "browser":
        oval(x1 + s * .08, y1 + s * .08, x2 - s * .08, y2 - s * .08, fill=color, outline="")
        oval(cx - s * .16, y1 + s * .08, cx + s * .16, y2 - s * .08, outline="#ffffff", width=max(1, w - 1))
        line(x1 + s * .08, cy, x2 - s * .08, cy, fill="#ffffff", width=max(1, w - 1))
        line(x1 + s * .16, cy - s * .2, x2 - s * .16, cy - s * .2, fill="#ffffff", width=max(1, w - 2))
        line(x1 + s * .16, cy + s * .2, x2 - s * .16, cy + s * .2, fill="#ffffff", width=max(1, w - 2))
    elif name in ("shield", "security"):
        canvas.create_polygon(cx, y1 + s * .06, x2 - s * .14, y1 + s * .2, x2 - s * .18, y1 + s * .6, cx, y2 - s * .06, x1 + s * .18, y1 + s * .6, x1 + s * .14, y1 + s * .2, fill=color, outline="", tags=t)
        line(cx - s * .16, cy + s * .02, cx - s * .04, cy + s * .14, cx + s * .18, cy - s * .12, fill="#ffffff", width=w + 1)
    elif name == "code":
        rounded_rectangle(canvas, x1 + s * .06, y1 + s * .1, x2 - s * .06, y2 - s * .1, s * .1, fill=color, outline="", tags=t)
        line(x1 + s * .34, y1 + s * .34, x1 + s * .2, cy, x1 + s * .34, y2 - s * .34, fill="#ffffff", width=w + 1)
        line(x2 - s * .34, y1 + s * .34, x2 - s * .2, cy, x2 - s * .34, y2 - s * .34, fill="#ffffff", width=w + 1)
        line(cx + s * .06, y1 + s * .28, cx - s * .06, y2 - s * .28, fill="#ffffff", width=w)
    elif name == "installer":
        rounded_rectangle(canvas, x1 + s * .12, y1 + s * .14, x2 - s * .12, y2 - s * .14, s * .08, fill=color, outline="", tags=t)
        line(cx, y1 + s * .24, cx, y1 + s * .56, fill="#ffffff", width=w + 1)
        line(cx - s * .13, y1 + s * .46, cx, y1 + s * .6, cx + s * .13, y1 + s * .46, fill="#ffffff", width=w + 1)
        line(x1 + s * .26, y2 - s * .26, x2 - s * .26, y2 - s * .26, fill="#ffffff", width=w)
    elif name == "disk":
        rounded_rectangle(canvas, x1 + s * .08, y1 + s * .3, x2 - s * .08, y2 - s * .3, s * .08, fill=color, outline="", tags=t)
        oval(x2 - s * .26, cy - s * .04, x2 - s * .18, cy + s * .04, fill="#5fe0a0", outline="")
    elif name == "trash":
        rounded_rectangle(canvas, x1 + s * .24, y1 + s * .26, x2 - s * .24, y2 - s * .08, s * .06, fill=color, outline="", tags=t)
        rect(x1 + s * .18, y1 + s * .2, x2 - s * .18, y1 + s * .27, fill=shade(color, 1.2), outline="")
        rect(cx - s * .08, y1 + s * .12, cx + s * .08, y1 + s * .2, fill=shade(color, 1.2), outline="")
    elif name == "pc":
        rounded_rectangle(canvas, x1 + s * .08, y1 + s * .14, x2 - s * .08, y2 - s * .3, s * .06, fill=color, outline="", tags=t)
        rect(cx - s * .06, y2 - s * .3, cx + s * .06, y2 - s * .2, fill=shade(color, .8), outline="")
        rect(cx - s * .2, y2 - s * .2, cx + s * .2, y2 - s * .14, fill=shade(color, .8), outline="")
    elif name == "media":
        oval(x1 + s * .08, y1 + s * .08, x2 - s * .08, y2 - s * .08, fill=color, outline="")
        canvas.create_polygon(cx - s * .1, cy - s * .18, cx - s * .1, cy + s * .18, cx + s * .2, cy, fill="#ffffff", outline="", tags=t)
    elif name == "office":
        rounded_rectangle(canvas, x1 + s * .1, y1 + s * .08, x2 - s * .1, y2 - s * .08, s * .08, fill=color, outline="", tags=t)
        line(x1 + s * .3, y1 + s * .3, x1 + s * .42, y2 - s * .3, cx, y1 + s * .46, x2 - s * .42, y2 - s * .3, x2 - s * .3, y1 + s * .3, fill="#ffffff", width=w)
    elif name == "network":
        oval(x1 + s * .1, y1 + s * .1, x2 - s * .1, y2 - s * .1, outline=color, width=w)
        line(x1 + s * .1, cy, x2 - s * .1, cy, fill=color, width=max(1, w - 1))
        oval(cx - s * .17, y1 + s * .1, cx + s * .17, y2 - s * .1, outline=color, width=max(1, w - 1))
    else:  # icône générique : tuile avec l'initiale
        rounded_rectangle(canvas, x1 + s * .08, y1 + s * .08, x2 - s * .08, y2 - s * .08, s * .16, fill=color, outline="", tags=t)
        canvas.create_text(cx, cy, text=(name[:1] or "?").upper(), fill="#ffffff", font=("TkDefaultFont", int(s * .42), "bold"), tags=t)


def icon_canvas(parent: tk.Misc, name: str, size: int = 40, background: str | None = None) -> tk.Canvas:
    """Un petit Canvas contenant l'icône (utilisable comme un widget)."""
    canvas = tk.Canvas(parent, width=size, height=size, highlightthickness=0, bd=0,
                       background=background or Theme.current()["bg"])
    draw_icon(canvas, name, size / 2, size / 2, size - 2)
    return canvas
