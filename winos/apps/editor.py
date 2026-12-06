"""Visual Studio Code : lance VSCodium (version libre de VS Code) s'il est installé dans l'image."""

from __future__ import annotations

import shutil
import subprocess
import tkinter as tk

from ..style import init_app

CANDIDATES = ("codium", "vscodium", "code", "code-oss")


def find_editor() -> str | None:
    for name in CANDIDATES:
        path = shutil.which(name)
        if path:
            return path
    return None


def run(arg: str = "") -> None:
    exe = find_editor()
    if exe:
        # --no-sandbox : nécessaire car la session graphique tourne en root dans l'image live
        subprocess.Popen([exe, "--no-sandbox", "--user-data-dir=/root/.config/VSCodium", *([arg] if arg else [])],
                         start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return
    from .notepad import Notepad
    root = Notepad(arg)
    root.root.title("Éditeur (VSCodium absent de cette image) - Bloc-notes")
    root.root.mainloop()
