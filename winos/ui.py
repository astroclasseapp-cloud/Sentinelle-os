"""Petits composants d'interface façon Windows 11 pour les applis : interrupteur, ligne de réglage, carte, bouton accent.

Chaque composant lit les couleurs du thème courant et se dessine avec `render` (anti-crénelé, coins arrondis).
"""

from __future__ import annotations

import subprocess
import tkinter as tk
from typing import Callable

from PIL import ImageTk

from . import render
from .style import Theme

_cache: dict[tuple, ImageTk.PhotoImage] = {}


def photo(key: tuple, make: Callable[[], object]) -> ImageTk.PhotoImage:
    if key not in _cache:
        _cache[key] = ImageTk.PhotoImage(make())  # type: ignore[arg-type]
    return _cache[key]


def run(*cmd: str, timeout: float = 8) -> tuple[int, str]:
    """Exécute une commande système ; renvoie (code, sortie). Jamais d'exception : (127, '') si absente."""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, (res.stdout or res.stderr).strip()
    except (OSError, subprocess.SubprocessError):
        return 127, ""


class Switch(tk.Label):
    """Interrupteur Marche/Arrêt. `command(valeur_bool)` est appelé à chaque changement."""

    def __init__(self, parent: tk.Misc, value: bool = False, command: Callable[[bool], None] | None = None, bg: str | None = None) -> None:
        theme = Theme.current()
        super().__init__(parent, bd=0, highlightthickness=0, background=bg or theme["surface2"], cursor="hand2")
        self.value, self.command, self.theme = value, command, theme
        self.bind("<Button-1>", lambda _e: self.set(not self.value, notify=True))
        self._paint()

    def _paint(self) -> None:
        img = photo(("switch", self.value, self.theme.accent, self.theme["sub"]), lambda: render.switch(self.value, self.theme.accent, self.theme["sub"]))
        self.configure(image=img)

    def set(self, value: bool, notify: bool = False) -> None:
        self.value = bool(value)
        self._paint()
        if notify and self.command:
            self.command(self.value)


class Row(tk.Frame):
    """Ligne de réglage : titre + description à gauche, contrôle à droite (`.control_area`)."""

    def __init__(self, parent: tk.Misc, title: str, subtitle: str = "", icon: str | None = None) -> None:
        theme = Theme.current()
        super().__init__(parent, background=theme["surface2"], highlightthickness=1, highlightbackground=theme["border"])
        self.pack(fill="x", padx=2, pady=3)
        if icon:
            img = photo(("icon", icon, 28), lambda: render.icon(icon, 28))
            tk.Label(self, image=img, bg=theme["surface2"]).pack(side="left", padx=(14, 4), pady=12)
        text = tk.Frame(self, bg=theme["surface2"])
        text.pack(side="left", padx=12, pady=14, fill="x", expand=True)
        tk.Label(text, text=title, bg=theme["surface2"], fg=theme["text"], anchor="w", font=theme.fonts["body"]).pack(anchor="w")
        self.sub_label = tk.Label(text, text=subtitle, bg=theme["surface2"], fg=theme["sub"], anchor="w", justify="left", font=theme.fonts["small"], wraplength=420)
        if subtitle:
            self.sub_label.pack(anchor="w")
        self.control_area = tk.Frame(self, bg=theme["surface2"])
        self.control_area.pack(side="right", padx=14)

    def set_subtitle(self, text: str) -> None:
        self.sub_label.configure(text=text)
        if not self.sub_label.winfo_ismapped():
            self.sub_label.pack(anchor="w")


def button(parent: tk.Misc, text: str, command: Callable[[], None], accent: bool = False) -> tk.Label:
    theme = Theme.current()
    normal = theme.accent if accent else theme["surface"]
    hover = render.shade_hex(normal, 1.15) if hasattr(render, "shade_hex") else normal
    label = tk.Label(parent, text=text, bg=normal, fg="#ffffff" if accent else theme["text"], padx=16, pady=6, cursor="hand2",
                     font=theme.fonts["body"], highlightthickness=1, highlightbackground=theme["border"])
    label.bind("<Button-1>", lambda _e: command())
    label.bind("<Enter>", lambda _e: label.configure(bg=hover if accent else theme["hover"]))
    label.bind("<Leave>", lambda _e: label.configure(bg=normal))
    return label


def heading(parent: tk.Misc, text: str, big: bool = False) -> tk.Label:
    theme = Theme.current()
    label = tk.Label(parent, text=text, bg=parent.cget("bg") if isinstance(parent, tk.Frame) else theme["surface"], fg=theme["text"], anchor="w",
                     font=theme.fonts["big" if big else "bold"])
    label.pack(anchor="w", padx=4, pady=(14 if not big else 6, 6))
    return label


class ScrollFrame(tk.Frame):
    """Cadre défilant (molette incluse) : les widgets s'ajoutent dans `.inner`."""

    def __init__(self, parent: tk.Misc, bg: str) -> None:
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        self.bar = tk.Scrollbar(self, orient="vertical", command=self.canvas.yview, width=10)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self.window = self.canvas.create_window(0, 0, anchor="nw", window=self.inner)
        self.canvas.configure(yscrollcommand=self.bar.set)
        self.bar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.inner.bind("<Configure>", lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self.window, width=e.width))
        for seq, delta in (("<Button-4>", -3), ("<Button-5>", 3)):
            self.canvas.bind_all(seq, lambda _e, d=delta: self._wheel(d))

    def _wheel(self, delta: int) -> None:
        if self.winfo_exists():
            self.canvas.yview_scroll(delta, "units")

    def clear(self) -> None:
        for child in self.inner.winfo_children():
            child.destroy()
        self.canvas.yview_moveto(0)
