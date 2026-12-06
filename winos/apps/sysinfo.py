"""Informations système : processeur (lu par l'outil assembleur), mémoire, noyau, disques, réseau, durée de fonctionnement."""

from __future__ import annotations

import os
import platform
import tkinter as tk
from pathlib import Path
from tkinter import ttk

from .. import ui
from ..style import init_app


def uptime_text(seconds: float) -> str:
    seconds = int(seconds)
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    return (f"{d} j " if d else "") + f"{h:02d}:{m:02d}:{s:02d}"


def read_uptime() -> float:
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0


def read_meminfo() -> dict[str, int]:
    info: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            info[key] = int(rest.split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return info


def collect() -> list[tuple[str, list[tuple[str, str]]]]:
    cpu = {}
    for line in ui.run("/usr/lib/sentinelle/cpuinfo")[1].splitlines():
        key, _, value = line.partition("=")
        cpu[key] = value
    mem = read_meminfo()
    total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    sections = [
        ("Système", [("Nom de l'appareil", platform.node()), ("Système", "Sentinelle OS 1.3"), ("Noyau", f"Linux {platform.release()}"),
                      ("Architecture", platform.machine()), ("Durée de fonctionnement", uptime_text(read_uptime()))]),
        ("Processeur", [("Modèle", cpu.get("brand", "—")), ("Fabricant", cpu.get("vendor", "—")), ("Cœurs logiques", str(os.cpu_count())),
                         ("Fonctions", cpu.get("features", "—").strip())]),
        ("Mémoire", [("Totale", f"{total // 2**20} Mo"), ("Disponible", f"{avail // 2**20} Mo"), ("Utilisée", f"{(total - avail) // 2**20} Mo"),
                      ("Swap", f"{mem.get('SwapTotal', 0) // 2**20} Mo")]),
        ("Carte graphique", [(l.split(":", 1)[0].split()[0], l.split(":", 2)[-1].strip()) for l in ui.run("lspci")[1].splitlines() if "VGA" in l or "3D" in l][:3] or [("Affichage", "non détectée")]),
    ]
    net = [(r[0], f"{r[1]} {r[2]}") for r in (l.split(None, 2) + ["", ""] for l in ui.run("ip", "-brief", "address")[1].splitlines()) if r[0] != "lo"]
    sections.append(("Réseau", net or [("Aucune interface", "")]))
    return sections


class SysInfo:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Informations système")
        self.c = self.theme.colors
        self.root.geometry("760x640")
        self.scroll = ui.ScrollFrame(self.root, self.c["bg"])
        self.scroll.pack(fill="both", expand=True, padx=14, pady=14)
        bar = tk.Frame(self.root, bg=self.c["bg"])
        bar.pack(fill="x", padx=14, pady=(0, 12))
        ui.button(bar, "Actualiser", self.refresh).pack(side="left")
        ui.button(bar, "Copier", self.copy).pack(side="left", padx=8)
        self.refresh()

    def refresh(self) -> None:
        self.scroll.clear()
        self.data = collect()
        for title, rows in self.data:
            ui.heading(self.scroll.inner, title)
            for name, value in rows:
                row = ui.Row(self.scroll.inner, name, "")
                tk.Label(row.control_area, text=value, bg=self.c["surface2"], fg=self.c["sub"], wraplength=420, justify="right").pack()

    def copy(self) -> None:
        text = "\n".join(f"[{t}]\n" + "\n".join(f"{n}: {v}" for n, v in rows) for t, rows in self.data)
        self.root.clipboard_clear()
        self.root.clipboard_append(text)


def run(arg: str = "") -> None:
    SysInfo().root.mainloop()
