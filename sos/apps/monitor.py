"""Moniteur système (type htop) : CPU, mémoire, disque, applis de l'OS et processus."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import ttk

from .. import sysinfo
from ..context import AppContext
from ..theme import ACCENT, ALT, BG, HOVER, MONO, TEXT
from .files import STYLE, configure_tree_style

REFRESH_MS = 2500


class MonitorApp(tk.Frame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, bg=BG)
        self.ctx = ctx
        self.cpu = sysinfo.CpuMeter()
        self.cpu.sample()
        self._fetching = False
        self._result: list[sysinfo.SystemProcess] | None = None
        configure_tree_style()

        self.gauges = tk.Label(
            self, bg=BG, fg=TEXT, justify="left", anchor="w", font=(MONO, 10), padx=8, pady=6,
        )
        self.gauges.pack(fill="x")

        header = tk.Frame(self, bg=ALT)
        header.pack(fill="x")
        tk.Label(header, text=" Applications de l'OS", bg=ALT, fg=ACCENT, font=(MONO, 9, "bold")).pack(side="left")
        tk.Button(
            header, text="Terminer", command=self.kill_selected, bg=ALT, fg=TEXT, relief="flat",
            activebackground=HOVER, activeforeground=TEXT, font=(MONO, 9),
        ).pack(side="right")
        self.apps = ttk.Treeview(self, columns=("name", "ws"), show="headings", style=STYLE, height=4, selectmode="browse")
        self.apps.heading("name", text="Application", anchor="w")
        self.apps.heading("ws", text="Espace", anchor="e")
        self.apps.column("name", width=300)
        self.apps.column("ws", width=70, anchor="e", stretch=False)
        self.apps.pack(fill="x")

        tk.Label(self, text=" Processus Windows/système (lecture seule)", bg=ALT, fg=ACCENT, anchor="w", font=(MONO, 9, "bold")).pack(fill="x", pady=(6, 0))
        self.tree = ttk.Treeview(self, columns=("pid", "name", "mem"), show="headings", style=STYLE, selectmode="browse")
        for column, label, width, anchor in (("pid", "PID", 70, "e"), ("name", "Nom", 300, "w"), ("mem", "Mémoire", 100, "e")):
            self.tree.heading(column, text=label, anchor=anchor)
            self.tree.column(column, width=width, anchor=anchor, stretch=column == "name")
        scroll = tk.Scrollbar(self, command=self.tree.yview, bg=ALT, troughcolor=BG)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.ctx.set_title("Moniteur")
        self.after(10, self._tick)

    def focus_main(self) -> None:
        self.tree.focus_set()

    def kill_selected(self) -> None:
        selection = self.apps.selection()
        if selection:
            self.ctx.kernel.kill(int(selection[0]))
            if self.winfo_exists():  # on peut s'être terminé soi-même
                self._fill_apps()

    # --- rafraîchissement ------------------------------------------------------
    def _tick(self) -> None:
        self._fill_gauges()
        self._fill_apps()
        if self._result is not None:
            self._fill_processes(self._result)
            self._result = None
        if not self._fetching:
            self._fetching = True
            threading.Thread(target=self._fetch, daemon=True).start()
        self.after(REFRESH_MS, self._tick)

    def _fetch(self) -> None:
        try:
            processes = sysinfo.system_processes()
        except Exception:
            processes = []
        self._result = sorted(processes, key=lambda item: item.memory, reverse=True)[:300]
        self._fetching = False

    def _fill_gauges(self) -> None:
        cpu = self.cpu.sample()
        memory = sysinfo.memory()
        disk = sysinfo.disk()
        lines = [f"CPU     {sysinfo.bar(cpu) if cpu is not None else 'n/d'}"]
        if memory:
            lines.append(f"Mémoire {sysinfo.bar(memory[0] / memory[1])}  {sysinfo.format_size(memory[0])} / {sysinfo.format_size(memory[1])}")
        if disk:
            lines.append(f"Disque  {sysinfo.bar(disk[0] / disk[1])}  {sysinfo.format_size(disk[0])} / {sysinfo.format_size(disk[1])}")
        lines.append(f"Session {sysinfo.format_duration(self.ctx.kernel.uptime())}")
        self.gauges.configure(text="\n".join(lines))

    def _fill_apps(self) -> None:
        selected = self.apps.selection()
        self.apps.delete(*self.apps.get_children())
        for process in self.ctx.kernel.running():
            self.apps.insert("", "end", iid=str(process.pid), values=(f"{process.pid}  {process.name}", process.workspace))
        keep = [item for item in selected if self.apps.exists(item)]
        if keep:
            self.apps.selection_set(keep)

    def _fill_processes(self, processes: list[sysinfo.SystemProcess]) -> None:
        top = self.tree.yview()[0]
        self.tree.delete(*self.tree.get_children())
        for item in processes:
            self.tree.insert("", "end", values=(item.pid, item.name, sysinfo.format_size(item.memory)))
        self.tree.yview_moveto(top)
