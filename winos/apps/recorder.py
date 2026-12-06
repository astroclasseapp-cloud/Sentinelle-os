"""Enregistreur audio : enregistre le micro en WAV (arecord) dans ~/Musique/Enregistrements et relit les enregistrements (aplay)."""

from __future__ import annotations

import shutil
import subprocess
import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from ..style import init_app

FOLDER = Path.home() / "Musique" / "Enregistrements"


def next_name(folder: Path = FOLDER) -> Path:
    return folder / time.strftime("Enregistrement %Y-%m-%d %H-%M-%S.wav")


def format_duration(seconds: float) -> str:
    seconds = int(seconds)
    return f"{seconds // 60:02d}:{seconds % 60:02d}"


class Recorder:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Enregistreur audio")
        self.c = self.theme.colors
        self.root.geometry("520x520")
        self.proc: subprocess.Popen | None = None
        self.player: subprocess.Popen | None = None
        self.started = 0.0
        self.label = tk.Label(self.root, text="00:00", bg=self.c["bg"], fg=self.c["text"], font=self.theme.fonts["huge"])
        self.label.pack(pady=(30, 10))
        self.button = tk.Button(self.root, text="●  Enregistrer", command=self.toggle, relief="flat", bg=self.c["danger"], fg="#ffffff", padx=24, pady=10, font=self.theme.fonts["bold"])
        self.button.pack()
        self.status = tk.Label(self.root, text="", bg=self.c["bg"], fg=self.c["sub"])
        self.status.pack(pady=8)
        self.tree = ttk.Treeview(self.root, show="tree", height=10)
        self.tree.pack(fill="both", expand=True, padx=20, pady=10)
        row = tk.Frame(self.root, bg=self.c["bg"])
        row.pack(pady=(0, 14))
        tk.Button(row, text="▶ Lire", command=self.play, relief="flat", bg=self.c["surface2"], fg=self.c["text"], padx=12).pack(side="left", padx=4)
        tk.Button(row, text="■ Arrêter la lecture", command=self.stop_play, relief="flat", bg=self.c["surface2"], fg=self.c["text"], padx=12).pack(side="left", padx=4)
        tk.Button(row, text="Supprimer", command=self.delete, relief="flat", bg=self.c["surface2"], fg=self.c["text"], padx=12).pack(side="left", padx=4)
        self.refresh()
        self.tick()
        self.root.protocol("WM_DELETE_WINDOW", self.close)

    def refresh(self) -> None:
        self.tree.delete(*self.tree.get_children())
        if FOLDER.is_dir():
            for path in sorted(FOLDER.glob("*.wav"), reverse=True):
                self.tree.insert("", "end", iid=str(path), text=path.name)

    def toggle(self) -> None:
        if self.proc:
            self.proc.terminate()
            self.proc = None
            self.button.configure(text="●  Enregistrer")
            self.status.configure(text="Enregistrement sauvegardé.")
            self.refresh()
            return
        if not shutil.which("arecord"):
            messagebox.showerror("Enregistreur", "arecord (alsa-utils) n'est pas installé.")
            return
        FOLDER.mkdir(parents=True, exist_ok=True)
        self.target = next_name()
        self.proc = subprocess.Popen(["arecord", "-q", "-f", "cd", str(self.target)], stderr=subprocess.PIPE)
        self.started = time.monotonic()
        time.sleep(0.3)
        if self.proc.poll() is not None:
            err = (self.proc.stderr.read() if self.proc.stderr else b"").decode(errors="replace").strip()
            self.proc = None
            messagebox.showerror("Enregistreur", err or "Aucun micro détecté.")
            return
        self.button.configure(text="■  Arrêter")
        self.status.configure(text="Enregistrement en cours…")

    def tick(self) -> None:
        if self.proc:
            self.label.configure(text=format_duration(time.monotonic() - self.started))
        self.root.after(500, self.tick)

    def play(self) -> None:
        sel = self.tree.selection()
        if sel and shutil.which("aplay"):
            self.stop_play()
            self.player = subprocess.Popen(["aplay", "-q", sel[0]])

    def stop_play(self) -> None:
        if self.player and self.player.poll() is None:
            self.player.terminate()

    def delete(self) -> None:
        for sel in self.tree.selection():
            Path(sel).unlink(missing_ok=True)
        self.refresh()

    def close(self) -> None:
        if self.proc:
            self.proc.terminate()
        self.stop_play()
        self.root.destroy()


def run(arg: str = "") -> None:
    Recorder().root.mainloop()
