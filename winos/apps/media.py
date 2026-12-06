"""Lecteur multimédia : lance mpv/vlc ; sinon un lecteur audio minimal via aplay/ffplay."""

from __future__ import annotations

import shutil
import subprocess
import tkinter as tk
from tkinter import filedialog

from ..style import init_app

PLAYERS = ("mpv", "vlc", "ffplay")


def run(arg: str = "") -> None:
    for name in PLAYERS:
        exe = shutil.which(name)
        if exe:
            args = [exe] + (["--force-window=yes"] if name == "mpv" else []) + ([arg] if arg else [])
            if not arg:
                root = tk.Tk()
                root.withdraw()
                chosen = filedialog.askopenfilename(title="Ouvrir un média")
                root.destroy()
                if not chosen:
                    return
                args.append(chosen)
            subprocess.Popen(args, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
    root = tk.Tk()
    init_app(root, "Lecteur multimédia")
    tk.Label(root, text="Aucun lecteur (mpv) dans cette image.", padx=24, pady=24).pack()
    root.mainloop()
