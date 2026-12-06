"""Gestionnaire des tâches : processus (CPU/mémoire), performances, fin de tâche — lit /proc directement."""

from __future__ import annotations

import os
import signal
import time
import tkinter as tk
from tkinter import messagebox, ttk

from ..style import init_app

CLK = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")


def read_processes() -> dict[int, dict]:
    """pid → {name, utime+stime (ticks), rss (octets)}"""
    result: dict[int, dict] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat", "r", encoding="utf-8", errors="replace") as handle:
                raw = handle.read()
            name = raw[raw.index("(") + 1:raw.rindex(")")]
            fields = raw[raw.rindex(")") + 2:].split()
            result[int(entry)] = {"name": name, "ticks": int(fields[11]) + int(fields[12]), "rss": int(fields[21]) * PAGE}
        except (OSError, ValueError, IndexError):
            continue
    return result


def cpu_total() -> tuple[int, int]:
    with open("/proc/stat", encoding="utf-8") as handle:
        values = [int(v) for v in handle.readline().split()[1:]]
    return sum(values), values[3] + (values[4] if len(values) > 4 else 0)


def memory_info() -> tuple[int, int]:
    info = {}
    with open("/proc/meminfo", encoding="utf-8") as handle:
        for line in handle:
            key, _, rest = line.partition(":")
            info[key] = int(rest.split()[0]) * 1024
    total = info.get("MemTotal", 1)
    return total, total - info.get("MemAvailable", info.get("MemFree", 0))


class TaskManager:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Gestionnaire des tâches")
        self.c = self.theme.colors
        self.root.geometry("760x560")
        self.prev = read_processes()
        self.prev_total = cpu_total()
        self.history: list[float] = []
        tabs = ttk.Notebook(self.root)
        tabs.pack(fill="both", expand=True)
        proc = ttk.Frame(tabs)
        perf = ttk.Frame(tabs)
        tabs.add(proc, text="Processus")
        tabs.add(perf, text="Performances")
        self.tree = ttk.Treeview(proc, columns=("pid", "cpu", "mem"), show="tree headings", selectmode="browse")
        for col, text, width in (("#0", "Nom", 320), ("pid", "PID", 70), ("cpu", "UC", 80), ("mem", "Mémoire", 110)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w" if col == "#0" else "e")
        self.tree.pack(fill="both", expand=True, padx=6, pady=6)
        ttk.Button(proc, text="Fin de tâche", command=self.kill).pack(anchor="e", padx=8, pady=(0, 8))
        self.summary = tk.Label(perf, anchor="w", bg=self.c["bg"], fg=self.c["text"], font=self.theme.fonts["title"])
        self.summary.pack(fill="x", padx=14, pady=10)
        self.graph = tk.Canvas(perf, height=240, bg=self.c["surface"], highlightthickness=1, highlightbackground=self.c["border"])
        self.graph.pack(fill="x", padx=14)
        self.memlabel = tk.Label(perf, anchor="w", bg=self.c["bg"], fg=self.c["text"])
        self.memlabel.pack(fill="x", padx=14, pady=10)
        self.membar = ttk.Progressbar(perf, maximum=100)
        self.membar.pack(fill="x", padx=14)
        self.root.after(200, self.update)

    def update(self) -> None:
        procs = read_processes()
        total, idle = cpu_total()
        dtotal = max(1, total - self.prev_total[0])
        usage = 100.0 * (1 - (idle - self.prev_total[1]) / dtotal)
        selected = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        rows = []
        for pid, info in procs.items():
            before = self.prev.get(pid, info)
            pct = 100.0 * (info["ticks"] - before["ticks"]) / dtotal if dtotal else 0
            rows.append((pid, info["name"], max(0.0, pct) * (os.cpu_count() or 1), info["rss"]))
        rows.sort(key=lambda r: (-r[2], -r[3]))
        for pid, name, pct, rss in rows[:200]:
            self.tree.insert("", "end", iid=str(pid), text=name, values=(pid, f"{pct:.1f} %", f"{rss / 1048576:.1f} Mo"))
        if selected and self.tree.exists(selected[0]):
            self.tree.selection_set(selected[0])
        self.prev, self.prev_total = procs, (total, idle)
        self.history.append(max(0.0, min(100.0, usage)))
        del self.history[:-60]
        self._draw(usage)
        self.root.after(1500, self.update)

    def _draw(self, usage: float) -> None:
        mem_total, mem_used = memory_info()
        self.summary.configure(text=f"UC  {usage:.0f} %   ·   {len(self.prev)} processus")
        self.memlabel.configure(text=f"Mémoire : {mem_used / 1073741824:.2f} Go / {mem_total / 1073741824:.2f} Go")
        self.membar["value"] = 100 * mem_used / mem_total
        cv = self.graph
        cv.delete("all")
        w, h = cv.winfo_width() or 700, 240
        points = []
        for i, value in enumerate(self.history):
            points += [w * i / 59, h - h * value / 100]
        if len(points) >= 4:
            cv.create_line(*points, fill=self.theme.accent, width=2)

    def kill(self) -> None:
        selected = self.tree.selection()
        if not selected:
            return
        pid = int(selected[0])
        if pid == os.getpid() or pid <= 1:
            messagebox.showwarning("Gestionnaire des tâches", "Ce processus ne peut pas être arrêté.")
            return
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError as exc:
            messagebox.showerror("Gestionnaire des tâches", str(exc))


def run(arg: str = "") -> None:
    TaskManager().root.mainloop()
