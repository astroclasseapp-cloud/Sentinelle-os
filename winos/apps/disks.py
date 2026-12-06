"""Disques : liste des volumes (lsblk), montage/démontage, et création du disque de données persistant."""

from __future__ import annotations

import json
import subprocess
import tkinter as tk
from tkinter import messagebox, ttk

from ..style import init_app


def list_block_devices() -> list[dict]:
    try:
        out = subprocess.run(["lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,FSTYPE,LABEL,MOUNTPOINT,RM"], capture_output=True, text=True, timeout=8).stdout
        data = json.loads(out).get("blockdevices", [])
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    flat: list[dict] = []

    def walk(items: list[dict], depth: int) -> None:
        for item in items:
            item["depth"] = depth
            flat.append(item)
            walk(item.get("children") or [], depth + 1)
    walk(data, 0)
    return flat


class Disks:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Disques")
        self.root.geometry("760x420")
        cols = ("size", "type", "fs", "label", "mount")
        self.tree = ttk.Treeview(self.root, columns=cols, selectmode="browse")
        for col, text, w in (("#0", "Périphérique", 160), ("size", "Taille", 90), ("type", "Type", 70), ("fs", "Système de fichiers", 130), ("label", "Nom", 120), ("mount", "Monté sur", 160)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=w)
        self.tree.pack(fill="both", expand=True, padx=10, pady=10)
        row = ttk.Frame(self.root)
        row.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Button(row, text="Monter", command=self.mount).pack(side="left")
        ttk.Button(row, text="Démonter", command=self.umount).pack(side="left", padx=6)
        ttk.Button(row, text="Actualiser", command=self.refresh).pack(side="right")
        self.refresh()

    def refresh(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for dev in list_block_devices():
            size = int(dev.get("size") or 0)
            self.tree.insert("", "end", iid=dev["name"], text="  " * dev["depth"] + dev["name"],
                             values=(f"{size / 1073741824:.1f} Go", dev.get("type", ""), dev.get("fstype") or "", dev.get("label") or "", dev.get("mountpoint") or ""))

    def _selected(self) -> str | None:
        sel = self.tree.selection()
        return sel[0] if sel else None

    def mount(self) -> None:
        name = self._selected()
        if not name:
            return
        target = f"/run/media/{name}"
        res = subprocess.run(["sh", "-c", f"mkdir -p {target} && mount /dev/{name} {target}"], capture_output=True, text=True)
        if res.returncode:
            messagebox.showerror("Disques", res.stderr.strip() or "Montage impossible.")
        self.refresh()

    def umount(self) -> None:
        name = self._selected()
        if not name:
            return
        res = subprocess.run(["umount", f"/dev/{name}"], capture_output=True, text=True)
        if res.returncode:
            messagebox.showerror("Disques", res.stderr.strip() or "Démontage impossible.")
        self.refresh()


def run(arg: str = "") -> None:
    Disks().root.mainloop()
