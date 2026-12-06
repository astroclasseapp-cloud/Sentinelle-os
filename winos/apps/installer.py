"""Installer un programme Windows (.exe / .msi) avec Wine, avec suivi de l'installation.

Honnêteté : Wine exécute une grande partie des logiciels Windows, mais pas tous (pilotes, anti-triche,
certaines protections). Un programme qui échoue est signalé, pas masqué.
"""

from __future__ import annotations

import os
import subprocess
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from ..catalog import find_wine, installed_windows_programs, run_exe
from ..style import init_app


class Installer:
    def __init__(self, path: str = "") -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Installer un programme")
        self.c = self.theme.colors
        self.root.geometry("640x460")
        ttk.Label(self.root, text="Installer un programme Windows", font=self.theme.fonts["title"]).pack(anchor="w", padx=20, pady=(18, 4))
        ttk.Label(self.root, text="Choisis un fichier .exe ou .msi : il est exécuté avec Wine.", style="Sub.TLabel").pack(anchor="w", padx=20)
        row = ttk.Frame(self.root)
        row.pack(fill="x", padx=20, pady=14)
        self.var = tk.StringVar(value=path)
        ttk.Entry(row, textvariable=self.var).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Parcourir…", command=self.browse).pack(side="left", padx=(8, 0))
        ttk.Button(self.root, text="Installer", style="Accent.TButton", command=self.install).pack(anchor="e", padx=20)
        self.log = tk.Text(self.root, height=10, bg=self.c["surface"], fg=self.c["text"], relief="flat", font=self.theme.fonts["mono"])
        self.log.pack(fill="both", expand=True, padx=20, pady=14)
        wine = find_wine()
        self._log("Wine : " + (wine if wine else "NON INSTALLÉ — impossible d'exécuter des .exe sur cette image.") + "\n")
        if path:
            self.install()

    def _log(self, text: str) -> None:
        self.log.insert("end", text)
        self.log.see("end")

    def browse(self) -> None:
        name = filedialog.askopenfilename(filetypes=[("Programmes Windows", "*.exe *.msi *.bat"), ("Tous", "*")])
        if name:
            self.var.set(name)

    def install(self) -> None:
        path = self.var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Installer", "Fichier introuvable.")
            return
        if not find_wine():
            messagebox.showerror("Installer", "Wine n'est pas installé sur ce système.")
            return
        self._log(f"Lancement de {Path(path).name}…\n")
        proc = run_exe(path)
        if proc is None:
            self._log("Échec du lancement.\n")
            return
        threading.Thread(target=self._wait, args=(proc,), daemon=True).start()

    def _wait(self, proc: subprocess.Popen) -> None:
        code = proc.wait()
        self.root.after(0, lambda: self._finished(code))

    def _finished(self, code: int) -> None:
        if code == 0:
            self._log("Terminé. Le programme apparaît dans le menu Démarrer s'il a créé un raccourci.\n")
            self._log(f"{len(installed_windows_programs())} programme(s) Windows détecté(s).\n")
        else:
            self._log(f"Le programme s'est terminé avec le code {code}. Si l'installation a échoué, ce logiciel n'est peut-être pas compatible avec Wine.\n")


def run(arg: str = "") -> None:
    Installer(arg).root.mainloop()
