"""Explorateur de fichiers : navigation, volet latéral, copier/couper/coller, renommer, supprimer (corbeille),
ouverture des fichiers avec l'application adaptée (les .exe passent par Wine)."""

from __future__ import annotations

import mimetypes
import os
import shutil
import subprocess
import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk

from ..catalog import launch
from ..style import init_app

TRASH = Path.home() / ".local" / "share" / "Trash" / "files"
TEXT_EXT = {".txt", ".md", ".py", ".c", ".h", ".json", ".log", ".cfg", ".ini", ".sh", ".js", ".html", ".css", ".yml", ".yaml", ".toml", ".csv"}
IMAGE_EXT = {".png", ".gif", ".ppm", ".pgm", ".jpg", ".jpeg", ".bmp"}


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if value < 1024 or unit == "To":
            return f"{int(value)} {unit}" if unit == "o" else f"{value:.1f} {unit}"
        value /= 1024
    return str(size)


def open_path(path: Path) -> None:
    """Ouvre un fichier avec l'application appropriée."""
    suffix = path.suffix.lower()
    if suffix in (".exe", ".msi", ".bat", ".lnk"):
        launch(str(path))
    elif suffix in TEXT_EXT or (mimetypes.guess_type(str(path))[0] or "").startswith("text"):
        launch(f"notepad:{path}")
    elif suffix in IMAGE_EXT:
        launch(f"photos:{path}")
    elif suffix == ".pdf":
        launch(f"pdf:{path}")
    elif suffix in (".zip", ".tar", ".tgz", ".gz"):
        launch(f"archive:{path}")
    elif suffix in (".mp3", ".mp4", ".mkv", ".wav", ".ogg", ".webm", ".avi"):
        launch(f"media:{path}")
    else:
        subprocess.Popen(["xdg-open", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def move_to_trash(path: Path) -> Path:
    TRASH.mkdir(parents=True, exist_ok=True)
    target = TRASH / path.name
    n = 1
    while target.exists() or target.is_symlink():
        target = TRASH / f"{path.stem} ({n}){path.suffix}"
        n += 1
    shutil.move(str(path), str(target))
    return target


class Explorer:
    def __init__(self, start: str = "") -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Explorateur de fichiers")
        self.c = self.theme.colors
        self.root.geometry("980x600")
        self.cwd = Path.home()
        self.history: list[Path] = []
        self.forward: list[Path] = []
        self.clipboard: tuple[str, list[Path]] | None = None
        self.show_hidden = tk.BooleanVar(value=False)

        top = ttk.Frame(self.root)
        top.pack(fill="x", padx=8, pady=6)
        for text, cmd in (("←", self.back), ("→", self.go_forward), ("↑", self.up), ("⟳", self.refresh)):
            ttk.Button(top, text=text, width=3, command=cmd).pack(side="left", padx=2)
        self.address = tk.StringVar()
        entry = ttk.Entry(top, textvariable=self.address)
        entry.pack(side="left", fill="x", expand=True, padx=6)
        entry.bind("<Return>", lambda _e: self.navigate(Path(os.path.expanduser(self.address.get()))))
        self.filter = tk.StringVar()
        search = ttk.Entry(top, textvariable=self.filter, width=22)
        search.pack(side="right")
        self.filter.trace_add("write", lambda *_: self.refresh())

        body = ttk.PanedWindow(self.root, orient="horizontal")
        body.pack(fill="both", expand=True)
        side = tk.Frame(body, bg=self.c["bg"], width=190)
        body.add(side, weight=0)
        places = [("Accueil", Path.home()), ("Bureau", Path.home() / "Bureau"), ("Documents", Path.home() / "Documents"),
                  ("Téléchargements", Path.home() / "Téléchargements"), ("Images", Path.home() / "Images"),
                  ("Musique", Path.home() / "Musique"), ("Vidéos", Path.home() / "Vidéos"), ("Racine du système", Path("/")),
                  ("Disques montés", Path("/run/media")), ("Corbeille", TRASH)]
        for name, target in places:
            label = tk.Label(side, text="  " + name, anchor="w", bg=self.c["bg"], fg=self.c["text"], cursor="hand2")
            label.pack(fill="x", padx=6, pady=1, ipady=4)
            label.bind("<Button-1>", lambda _e, t=target: self.navigate(t))
            label.bind("<Enter>", lambda _e, l=label: l.configure(bg=self.c["hover"]))
            label.bind("<Leave>", lambda _e, l=label: l.configure(bg=self.c["bg"]))
            if name != "Racine du système" and name != "Disques montés" and name != "Accueil":
                try:
                    target.mkdir(parents=True, exist_ok=True)
                except OSError:
                    pass

        right = ttk.Frame(body)
        body.add(right, weight=1)
        cols = ("size", "type", "date")
        self.tree = ttk.Treeview(right, columns=cols, selectmode="extended")
        self.tree.heading("#0", text="Nom")
        self.tree.heading("size", text="Taille")
        self.tree.heading("type", text="Type")
        self.tree.heading("date", text="Modifié le")
        self.tree.column("#0", width=380)
        self.tree.column("size", width=90, anchor="e")
        self.tree.column("type", width=120)
        self.tree.column("date", width=150)
        scroll = ttk.Scrollbar(right, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.status = tk.Label(self.root, anchor="w", bg=self.c["surface2"], fg=self.c["sub"])
        self.status.pack(fill="x", side="bottom")
        self.tree.bind("<Double-1>", lambda _e: self.open_selected())
        self.tree.bind("<Return>", lambda _e: self.open_selected())
        self.tree.bind("<Button-3>", self._context)
        self.tree.bind("<Delete>", lambda _e: self.delete())
        self.tree.bind("<F2>", lambda _e: self.rename())
        self.root.bind("<Control-c>", lambda _e: self.copy("copy"))
        self.root.bind("<Control-x>", lambda _e: self.copy("cut"))
        self.root.bind("<Control-v>", lambda _e: self.paste())
        self.root.bind("<BackSpace>", lambda _e: self.up())
        self.root.bind("<Alt-Left>", lambda _e: self.back())
        self.navigate(Path(start) if start == "trash" and False else (TRASH if start == "trash" else (Path(start) if start else Path.home())), record=False)

    # -- navigation
    def navigate(self, path: Path, record: bool = True) -> None:
        path = Path(path)
        if path.is_file():
            open_path(path)
            return
        if not path.is_dir():
            messagebox.showerror("Explorateur", f"Dossier introuvable :\n{path}")
            return
        if record and path != self.cwd:
            self.history.append(self.cwd)
            self.forward.clear()
        self.cwd = path
        self.refresh()

    def back(self) -> None:
        if self.history:
            self.forward.append(self.cwd)
            self.cwd = self.history.pop()
            self.refresh()

    def go_forward(self) -> None:
        if self.forward:
            self.history.append(self.cwd)
            self.cwd = self.forward.pop()
            self.refresh()

    def up(self) -> None:
        if self.cwd.parent != self.cwd:
            self.navigate(self.cwd.parent)

    def refresh(self) -> None:
        self.address.set(str(self.cwd))
        self.root.title(f"{self.cwd.name or '/'} - Explorateur de fichiers")
        self.tree.delete(*self.tree.get_children())
        needle = self.filter.get().lower()
        try:
            entries = sorted(self.cwd.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except OSError as exc:
            self.status.configure(text=f"Accès refusé : {exc}")
            return
        shown = 0
        for entry in entries:
            if entry.name.startswith(".") and not self.show_hidden.get():
                continue
            if needle and needle not in entry.name.lower():
                continue
            try:
                stat = entry.stat()
            except OSError:
                continue
            kind = "Dossier" if entry.is_dir() else (entry.suffix[1:].upper() + " fichier" if entry.suffix else "Fichier")
            size = "" if entry.is_dir() else human_size(stat.st_size)
            icon = "📁 " if entry.is_dir() else ("🪟 " if entry.suffix.lower() == ".exe" else "📄 ")
            self.tree.insert("", "end", iid=str(entry), text=icon + entry.name, values=(size, kind, time.strftime("%d/%m/%Y %H:%M", time.localtime(stat.st_mtime))))
            shown += 1
        self.status.configure(text=f"{shown} élément(s)")

    # -- actions
    def selection(self) -> list[Path]:
        return [Path(i) for i in self.tree.selection()]

    def open_selected(self) -> None:
        for path in self.selection()[:1]:
            self.navigate(path) if path.is_dir() else open_path(path)

    def copy(self, mode: str) -> None:
        items = self.selection()
        if items:
            self.clipboard = (mode, items)
            self.status.configure(text=f"{len(items)} élément(s) {'copié(s)' if mode == 'copy' else 'coupé(s)'}")

    def paste(self) -> None:
        if not self.clipboard:
            return
        mode, items = self.clipboard
        for src in items:
            dest = self.cwd / src.name
            n = 1
            while dest.exists():
                dest = self.cwd / f"{src.stem} - copie{'' if n == 1 else f' ({n})'}{src.suffix}"
                n += 1
            try:
                if mode == "copy":
                    shutil.copytree(src, dest, symlinks=True) if src.is_dir() else shutil.copy2(src, dest)
                else:
                    shutil.move(str(src), str(dest))
            except (OSError, shutil.Error) as exc:
                messagebox.showerror("Explorateur", str(exc))
        if mode == "cut":
            self.clipboard = None
        self.refresh()

    def delete(self) -> None:
        items = self.selection()
        if not items:
            return
        in_trash = self.cwd == TRASH
        text = f"Supprimer définitivement {len(items)} élément(s) ?" if in_trash else f"Déplacer {len(items)} élément(s) vers la corbeille ?"
        if not messagebox.askyesno("Explorateur", text):
            return
        for path in items:
            try:
                if in_trash:
                    shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
                else:
                    move_to_trash(path)
            except OSError as exc:
                messagebox.showerror("Explorateur", str(exc))
        self.refresh()

    def rename(self) -> None:
        items = self.selection()
        if len(items) != 1:
            return
        new = simpledialog.askstring("Renommer", "Nouveau nom :", initialvalue=items[0].name, parent=self.root)
        if new and "/" not in new and new not in (".", ".."):
            try:
                items[0].rename(items[0].with_name(new))
            except OSError as exc:
                messagebox.showerror("Explorateur", str(exc))
            self.refresh()

    def new_folder(self) -> None:
        name = simpledialog.askstring("Nouveau dossier", "Nom du dossier :", parent=self.root)
        if name and "/" not in name:
            try:
                (self.cwd / name).mkdir()
            except OSError as exc:
                messagebox.showerror("Explorateur", str(exc))
            self.refresh()

    def new_file(self) -> None:
        name = simpledialog.askstring("Nouveau fichier", "Nom du fichier :", parent=self.root)
        if name and "/" not in name:
            try:
                (self.cwd / name).touch(exist_ok=False)
            except OSError as exc:
                messagebox.showerror("Explorateur", str(exc))
            self.refresh()

    def properties(self) -> None:
        for path in self.selection()[:1]:
            st = path.stat()
            from .. import native
            h = native.file_hashes(path) if path.is_file() else None
            extra = f"\nCRC-32C : {h['crc32c']}\nFNV-1a : {h['fnv1a']}" if h else ""
            messagebox.showinfo("Propriétés", f"{path.name}\n\nEmplacement : {path.parent}\nTaille : {human_size(st.st_size)}\n"
                                              f"Modifié : {time.strftime('%d/%m/%Y %H:%M:%S', time.localtime(st.st_mtime))}\nDroits : {oct(st.st_mode & 0o777)}{extra}")

    def _context(self, event: tk.Event) -> None:
        row = self.tree.identify_row(event.y)
        if row and row not in self.tree.selection():
            self.tree.selection_set(row)
        menu = tk.Menu(self.root, tearoff=0)
        if self.selection():
            menu.add_command(label="Ouvrir", command=self.open_selected)
            if self.selection()[0].suffix.lower() in (".exe", ".msi"):
                menu.add_command(label="Exécuter avec Wine", command=lambda: launch(str(self.selection()[0])))
            menu.add_separator()
            menu.add_command(label="Couper", command=lambda: self.copy("cut"))
            menu.add_command(label="Copier", command=lambda: self.copy("copy"))
            menu.add_command(label="Renommer", command=self.rename)
            menu.add_command(label="Supprimer", command=self.delete)
            menu.add_command(label="Propriétés", command=self.properties)
            menu.add_separator()
        menu.add_command(label="Coller", command=self.paste)
        menu.add_command(label="Nouveau dossier", command=self.new_folder)
        menu.add_command(label="Nouveau fichier texte", command=self.new_file)
        menu.add_checkbutton(label="Afficher les fichiers cachés", variable=self.show_hidden, command=self.refresh)
        menu.add_command(label="Ouvrir un terminal ici", command=lambda: launch(f"terminal:{self.cwd}"))
        menu.tk_popup(event.x_root, event.y_root)


def run(arg: str = "") -> None:
    Explorer(arg).root.mainloop()
