"""Écran de secours bleu (comme l'écran bleu de Windows) : affiché quand la session plante plusieurs fois de suite.

Lancé par l'init (C) en dernier recours : explique ce qui s'est passé, montre la fin des journaux, et propose
de redémarrer la session, de passer sur le thème hacker, de redémarrer ou d'éteindre.
"""

from __future__ import annotations

import os
import subprocess
import tkinter as tk
from pathlib import Path

LOGS = [Path("/var/log/xorg-session.log"), Path.home() / ".local" / "state" / "sentinelle" / "errors.log", Path("/var/log/sentinelle-watchd.log")]


def tail(path: Path, lines: int = 12) -> str:
    try:
        return "\n".join(path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:])
    except OSError:
        return ""


def action(name: str) -> None:
    try:
        Path("/run/sentinelle-action").write_text(name + "\n")
    except OSError:
        pass
    subprocess.Popen(["pkill", "-TERM", "-f", "Xorg"])


def run(arg: str = "") -> None:
    root = tk.Tk()
    root.attributes("-fullscreen", True)
    root.configure(background="#0078d4")
    root.title("Sentinelle OS — problème")
    tk.Label(root, text=":(", bg="#0078d4", fg="#ffffff", font=("TkDefaultFont", 96)).pack(anchor="w", padx=80, pady=(60, 0))
    tk.Label(root, text="Ton PC a rencontré un problème et la session graphique a dû s'arrêter.",
             bg="#0078d4", fg="#ffffff", font=("TkDefaultFont", 22), wraplength=1000, justify="left").pack(anchor="w", padx=84, pady=10)
    reason = arg or "SESSION_CRASH_LOOP"
    tk.Label(root, text=f"Code d'arrêt : {reason}", bg="#0078d4", fg="#ffffff", font=("TkDefaultFont", 14)).pack(anchor="w", padx=84)
    box = tk.Text(root, height=12, width=110, bg="#0a5ea8", fg="#ffffff", relief="flat", font=("TkFixedFont", 10))
    for log in LOGS:
        text = tail(log)
        if text:
            box.insert("end", f"--- {log} ---\n{text}\n\n")
    box.configure(state="disabled")
    box.pack(anchor="w", padx=84, pady=20)
    row = tk.Frame(root, bg="#0078d4")
    row.pack(anchor="w", padx=84)
    for text, cmd in (("Redémarrer la session", lambda: action("session")),
                      ("Thème hacker", lambda: (_set_hacker(), action("session"))),
                      ("Redémarrer", lambda: action("reboot")), ("Éteindre", lambda: action("poweroff"))):
        tk.Button(row, text=text, command=cmd, relief="flat", bg="#ffffff", fg="#0078d4", padx=16, pady=8).pack(side="left", padx=6)
    root.mainloop()


def _set_hacker() -> None:
    from ..style import load_config, save_config
    config = load_config()
    config["shell"] = "hacker"
    save_config(config)
