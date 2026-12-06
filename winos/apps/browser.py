"""Navigateur : lance un vrai navigateur installé (Firefox/Epiphany/Chromium) ; sinon explique quoi installer."""

from __future__ import annotations

import shutil
import subprocess
import tkinter as tk

from ..style import init_app

CANDIDATES = ("firefox", "epiphany-browser", "epiphany", "chromium", "chromium-browser", "falkon")


def find_browser() -> str | None:
    for name in CANDIDATES:
        path = shutil.which(name)
        if path:
            return path
    return None


def run(arg: str = "") -> None:
    exe = find_browser()
    if exe:
        subprocess.Popen([exe, *([arg] if arg else [])], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return
    root = tk.Tk()
    init_app(root, "Navigateur")
    tk.Label(root, text="Aucun navigateur n'est installé dans cette image.\nIl est ajouté à la construction (paquet epiphany-browser).", padx=24, pady=24).pack()
    root.mainloop()
