"""Explorateur de fichiers : parcourir, analyser avec Sentinelle, éditer du texte.

Il n'exécute jamais un fichier : un double-clic ouvre un dossier ou, pour un
fichier texte, l'éditeur. C'est voulu dans un environnement qui héberge un antivirus.
"""

from __future__ import annotations

import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk

from .. import sysinfo
from ..context import AppContext
from ..theme import ACCENT, ALT, BG, HOVER, MONO, MUTED, TEXT

MAX_ENTRIES = 5000
STYLE = "Sos.Treeview"


def configure_tree_style() -> None:
    style = ttk.Style()
    style.configure(
        STYLE, background=BG, foreground=TEXT, fieldbackground=BG, rowheight=22,
        font=(MONO, 9), bordercolor=BG, lightcolor=BG, darkcolor=BG, borderwidth=0,
    )
    style.configure(
        f"{STYLE}.Heading", background=TEXT, foreground="#0b6fb8", relief="flat",
        font=(MONO, 9, "bold"),
    )
    style.map(STYLE, background=[("selected", HOVER)], foreground=[("selected", TEXT)])
    style.layout(STYLE, [("Treeview.treearea", {"sticky": "nswe"})])


def looks_like_text(path: Path) -> bool:
    try:
        if not path.is_file():  # évite de bloquer sur un tube ou un périphérique
            return False
        with open(path, "rb") as handle:
            return b"\x00" not in handle.read(4096)
    except OSError:
        return False


class FilesApp(tk.Frame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, bg=BG)
        self.ctx = ctx
        self.show_hidden = tk.BooleanVar(value=False)
        self.path_var = tk.StringVar()
        self.status = tk.StringVar()
        self.entries: dict[str, Path] = {}
        configure_tree_style()

        bar = tk.Frame(self, bg=ALT)
        bar.pack(fill="x")
        for label, command in (
            ("↑", self.go_up), ("~", self.go_home), ("⟳", self.refresh),
            ("Analyser", self.scan_selected), ("Éditer", self.edit_selected),
            ("+ Dossier", self.new_folder),
        ):
            tk.Button(
                bar, text=label, command=command, bg=ALT, fg=TEXT, relief="flat",
                activebackground=HOVER, activeforeground=TEXT, font=(MONO, 9), padx=8,
            ).pack(side="left")
        tk.Checkbutton(
            bar, text="cachés", variable=self.show_hidden, command=self.refresh, bg=ALT,
            fg=MUTED, selectcolor=BG, activebackground=ALT, activeforeground=TEXT,
            font=(MONO, 9),
        ).pack(side="right", padx=6)
        entry = tk.Entry(
            self, textvariable=self.path_var, bg=BG, fg=ACCENT, insertbackground=ACCENT,
            relief="flat", font=(MONO, 10), highlightthickness=1,
            highlightbackground="#3a5a78", highlightcolor=ACCENT,
        )
        entry.pack(fill="x", padx=4, pady=4)
        entry.bind("<Return>", lambda _e: self.go(Path(self.path_var.get())))

        columns = ("size", "modified")
        self.tree = ttk.Treeview(self, columns=columns, style=STYLE, selectmode="browse")
        self.tree.heading("#0", text="Nom", anchor="w")
        self.tree.heading("size", text="Taille", anchor="e")
        self.tree.heading("modified", text="Modifié", anchor="w")
        self.tree.column("#0", width=360, stretch=True)
        self.tree.column("size", width=90, anchor="e", stretch=False)
        self.tree.column("modified", width=140, stretch=False)
        self.tree.tag_configure("dir", foreground=ACCENT)
        scroll = tk.Scrollbar(self, command=self.tree.yview, bg=ALT, troughcolor=BG)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Double-1>", lambda _e: self.open_selected())
        self.tree.bind("<Return>", lambda _e: self.open_selected())
        self.tree.bind("<BackSpace>", lambda _e: self.go_up())
        tk.Label(
            self, textvariable=self.status, bg=ALT, fg=MUTED, anchor="w", font=(MONO, 9),
        ).pack(side="bottom", fill="x")
        start = Path(ctx.extra["path"]) if ctx.extra.get("path") else Path.home()
        self.cwd = start if start.is_dir() else Path.home()
        self.refresh()

    def focus_main(self) -> None:
        self.tree.focus_set()

    def handle_request(self, extra: dict) -> None:
        if extra.get("path"):
            self.go(Path(extra["path"]))

    # --- navigation ------------------------------------------------------------
    def go(self, path: Path) -> None:
        if not path.is_dir():
            self.status.set(f"introuvable : {path}")
            return
        self.cwd = path
        self.refresh()

    def go_up(self) -> None:
        parent = self.cwd.parent
        if parent != self.cwd:
            self.go(parent)

    def go_home(self) -> None:
        self.go(Path.home())

    def refresh(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.entries.clear()
        self.path_var.set(str(self.cwd))
        self.ctx.set_title(f"Fichiers — {self.cwd.name or self.cwd}")
        try:
            items = list(self.cwd.iterdir())
        except OSError as error:
            self.status.set(f"lecture impossible : {error.strerror or error}")
            return
        hidden = self.show_hidden.get()
        rows = []
        for item in items:
            if item.name.startswith(".") and not hidden:
                continue
            try:
                info = item.stat()
                is_dir = item.is_dir()
            except OSError:
                info, is_dir = None, False
            rows.append((not is_dir, item.name.lower(), item, info, is_dir))
        rows.sort(key=lambda row: (row[0], row[1]))
        truncated = len(rows) > MAX_ENTRIES
        for _flag, _key, item, info, is_dir in rows[:MAX_ENTRIES]:
            size = "" if is_dir or info is None else sysinfo.format_size(info.st_size)
            when = "" if info is None else time.strftime("%Y-%m-%d %H:%M", time.localtime(info.st_mtime))
            name = f"{item.name}/" if is_dir else item.name
            iid = self.tree.insert("", "end", text=name, values=(size, when), tags=("dir",) if is_dir else ())
            self.entries[iid] = item
        extra = f" (affichage limité à {MAX_ENTRIES})" if truncated else ""
        self.status.set(f"{len(rows)} élément(s){extra}")

    def selected(self) -> Path | None:
        selection = self.tree.selection()
        return self.entries.get(selection[0]) if selection else None

    # --- actions ---------------------------------------------------------------
    def open_selected(self) -> None:
        target = self.selected()
        if target is None:
            return
        if target.is_dir():
            self.go(target)
        elif looks_like_text(target):
            self.ctx.desktop.launch("editor", path=str(target))
        else:
            self.status.set("fichier non texte : il n'est pas exécuté ici (utilise « Analyser »)")

    def edit_selected(self) -> None:
        target = self.selected()
        if target is not None and target.is_file():
            self.ctx.desktop.launch("editor", path=str(target))

    def scan_selected(self) -> None:
        target = self.selected() or self.cwd
        self.ctx.desktop.launch("sentinelle", target=str(target))
        self.status.set(f"analyse confiée à Sentinelle : {target}")

    def new_folder(self) -> None:
        name = simpledialog.askstring("Nouveau dossier", "Nom du dossier :", parent=self)
        if not name:
            return
        try:
            (self.cwd / name).mkdir()
        except OSError as error:
            messagebox.showerror("Création impossible", error.strerror or str(error), parent=self)
            return
        self.refresh()
