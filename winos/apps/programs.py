"""Programmes installés : liste des programmes Windows (Wine) avec lancement et désinstallation."""

from __future__ import annotations

import subprocess
import tkinter as tk
from tkinter import messagebox, ttk

from ..catalog import find_wine, installed_windows_programs, launch
from ..style import init_app


class Programs:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Programmes installés")
        self.root.geometry("620x480")
        self.tree = ttk.Treeview(self.root, columns=("src",), selectmode="browse")
        self.tree.heading("#0", text="Programme")
        self.tree.heading("src", text="Raccourci")
        self.tree.column("#0", width=300)
        self.tree.column("src", width=260)
        self.tree.pack(fill="both", expand=True, padx=10, pady=10)
        row = ttk.Frame(self.root)
        row.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Button(row, text="Lancer", style="Accent.TButton", command=self.start).pack(side="left")
        ttk.Button(row, text="Désinstaller (Wine)", command=lambda: subprocess.Popen([find_wine() or "wine", "uninstaller"], start_new_session=True)
                   if find_wine() else messagebox.showerror("Programmes", "Wine n'est pas installé.")).pack(side="left", padx=6)
        ttk.Button(row, text="Installer…", command=lambda: launch("installer")).pack(side="right")
        ttk.Button(row, text="Actualiser", command=self.refresh).pack(side="right", padx=6)
        self.apps = {}
        self.refresh()

    def refresh(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.apps = {a.key: a for a in installed_windows_programs()}
        for key, app in self.apps.items():
            self.tree.insert("", "end", iid=key, text=app.title, values=(key[5:],))

    def start(self) -> None:
        sel = self.tree.selection()
        if sel:
            launch(sel[0])


def run(arg: str = "") -> None:
    Programs().root.mainloop()
