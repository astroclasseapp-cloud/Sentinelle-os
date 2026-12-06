"""Gestionnaire de périphériques : PCI, USB, disques, réseau et modules du noyau chargés."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from .. import ui
from ..style import init_app


def parse_lspci(text: str) -> list[tuple[str, str]]:
    """(catégorie, description) pour chaque ligne de `lspci`."""
    rows = []
    for line in text.splitlines():
        parts = line.split(" ", 1)
        if len(parts) < 2 or ":" not in parts[1]:
            continue
        cat, _, desc = parts[1].partition(": ")
        rows.append((cat.strip(), desc.strip()))
    return rows


def parse_lsmod(text: str) -> list[str]:
    return [line.split()[0] for line in text.splitlines()[1:] if line.split()]


def collect() -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for cat, desc in parse_lspci(ui.run("lspci")[1]):
        groups.setdefault(cat, []).append(desc)
    usb = [l.split("ID", 1)[-1].strip() for l in ui.run("lsusb")[1].splitlines() if "ID" in l]
    if usb:
        groups["Contrôleurs et périphériques USB"] = usb
    disks = [f"{d.get('name')}  {int(d.get('size') or 0) / 2**30:.1f} Go  {d.get('type', '')}" for d in _lsblk()]
    if disks:
        groups["Disques"] = disks
    nets = [l.split()[0] for l in ui.run("ip", "-brief", "link")[1].splitlines() if l.split()]
    if nets:
        groups["Cartes réseau"] = nets
    mods = parse_lsmod(ui.run("lsmod")[1])
    if mods:
        groups["Modules du noyau chargés"] = mods
    return groups


def _lsblk() -> list[dict]:
    import json
    code, out = ui.run("lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE")
    try:
        return json.loads(out).get("blockdevices", []) if code == 0 else []
    except ValueError:
        return []


class DevMgr:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Gestionnaire de périphériques")
        self.root.geometry("760x620")
        self.tree = ttk.Treeview(self.root, show="tree")
        self.tree.pack(fill="both", expand=True, padx=8, pady=8)
        bar = ttk.Frame(self.root)
        bar.pack(fill="x", padx=8, pady=(0, 8))
        ttk.Button(bar, text="Actualiser", command=self.fill).pack(side="left")
        self.fill()

    def fill(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for group, items in collect().items():
            node = self.tree.insert("", "end", text=f"{group} ({len(items)})", open=group.startswith(("VGA", "Ethernet", "Disques")))
            for item in items:
                self.tree.insert(node, "end", text=item)


def run(arg: str = "") -> None:
    DevMgr().root.mainloop()
