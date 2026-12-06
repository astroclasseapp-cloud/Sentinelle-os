"""Observateur d'événements : messages du noyau (dmesg), erreurs des applications, rapports de plantage et journal du surveillant."""

from __future__ import annotations

import re
import tkinter as tk
from pathlib import Path
from tkinter import ttk

from .. import ui
from ..errors import LOG_FILE
from ..style import init_app

LEVEL_WORDS = (("error", "Erreur"), ("fail", "Erreur"), ("warn", "Avertissement"), ("segfault", "Erreur"), ("denied", "Avertissement"))


def classify(line: str) -> str:
    low = line.lower()
    for word, label in LEVEL_WORDS:
        if word in low:
            return label
    return "Information"


def read_sources() -> dict[str, list[str]]:
    sources = {"Noyau (dmesg)": ui.run("dmesg", timeout=5)[1].splitlines()[-400:]}
    if LOG_FILE.exists():
        sources["Erreurs des applications"] = LOG_FILE.read_text(errors="replace").splitlines()[-400:]
    wd = Path("/var/log/sentinelle-watchd.log")
    if wd.exists():
        sources["Surveillant système"] = wd.read_text(errors="replace").splitlines()[-400:]
    crashes = sorted(Path("/var/crash").glob("*.txt")) if Path("/var/crash").is_dir() else []
    sources["Rapports de plantage"] = [f"{p.name}: " + " ".join(p.read_text(errors="replace").split("\n")[1:4]) for p in crashes[-100:]]
    return sources


class EventViewer:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Observateur d'événements")
        self.c = self.theme.colors
        self.root.geometry("980x620")
        self.sources = read_sources()
        pane = ttk.PanedWindow(self.root, orient="horizontal")
        pane.pack(fill="both", expand=True)
        self.names = tk.Listbox(pane, exportselection=False, bg=self.c["surface"], fg=self.c["text"], relief="flat", selectbackground=self.theme.accent, width=26, activestyle="none")
        pane.add(self.names, weight=0)
        right = ttk.Frame(pane)
        pane.add(right, weight=1)
        top = ttk.Frame(right)
        top.pack(fill="x", padx=8, pady=6)
        self.filter = tk.StringVar()
        ttk.Entry(top, textvariable=self.filter).pack(side="left", fill="x", expand=True)
        self.level = ttk.Combobox(top, values=["Tous", "Erreur", "Avertissement", "Information"], state="readonly", width=14)
        self.level.set("Tous")
        self.level.pack(side="left", padx=6)
        ttk.Button(top, text="Actualiser", command=self.reload).pack(side="left")
        self.tree = ttk.Treeview(right, columns=("level",), show="tree headings")
        self.tree.heading("#0", text="Message")
        self.tree.heading("level", text="Niveau")
        self.tree.column("#0", width=700)
        self.tree.column("level", width=110)
        self.tree.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.tree.tag_configure("Erreur", foreground=self.c["danger"])
        self.tree.tag_configure("Avertissement", foreground=self.c["warn"])
        for name in self.sources:
            self.names.insert("end", name)
        self.names.selection_set(0)
        self.names.bind("<<ListboxSelect>>", lambda _e: self.draw())
        self.filter.trace_add("write", lambda *_: self.draw())
        self.level.bind("<<ComboboxSelected>>", lambda _e: self.draw())
        self.draw()

    def reload(self) -> None:
        self.sources = read_sources()
        self.draw()

    def draw(self) -> None:
        self.tree.delete(*self.tree.get_children())
        sel = self.names.curselection()
        if not sel:
            return
        lines = self.sources.get(self.names.get(sel[0]), [])
        needle, level = self.filter.get().lower(), self.level.get()
        shown = 0
        for line in lines:
            kind = classify(line)
            if (level != "Tous" and kind != level) or (needle and needle not in line.lower()):
                continue
            self.tree.insert("", "end", text=re.sub(r"\s+", " ", line)[:300], values=(kind,), tags=(kind,))
            shown += 1
        if not shown:
            self.tree.insert("", "end", text="Aucun événement.", values=("",))


def run(arg: str = "") -> None:
    EventViewer().root.mainloop()
