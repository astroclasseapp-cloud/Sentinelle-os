"""Archives : crée et extrait des fichiers .zip / .tar.gz, avec protection contre les chemins dangereux (« zip slip »)."""

from __future__ import annotations

import tarfile
import tkinter as tk
import zipfile
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from ..style import init_app

MAX_TOTAL = 4 * 1024 ** 3  # refus au-delà de 4 Go décompressés (bombe de décompression)


def safe_target(base: Path, member: str) -> Path:
    """Chemin d'extraction sûr : lève ValueError si le membre sort du dossier de destination."""
    target = (base / member).resolve()
    if base.resolve() not in target.parents and target != base.resolve():
        raise ValueError(f"chemin dangereux dans l'archive : {member}")
    return target


def list_archive(path: Path) -> list[tuple[str, int]]:
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            return [(i.filename, i.file_size) for i in zf.infolist()]
    if tarfile.is_tarfile(path):
        with tarfile.open(path) as tf:
            return [(m.name, m.size) for m in tf.getmembers()]
    raise ValueError("format non reconnu")


def extract(path: Path, dest: Path) -> int:
    """Extrait `path` dans `dest`. Renvoie le nombre de fichiers. Refuse les chemins dangereux et les bombes."""
    dest.mkdir(parents=True, exist_ok=True)
    entries = list_archive(path)
    if sum(size for _n, size in entries) > MAX_TOTAL:
        raise ValueError("archive trop volumineuse une fois décompressée")
    for name, _size in entries:
        safe_target(dest, name)
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            zf.extractall(dest)
    else:
        with tarfile.open(path) as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk() or member.isdev():
                    continue  # liens et périphériques ignorés par prudence
                tf.extract(member, dest, filter="data") if hasattr(tarfile, "data_filter") else tf.extract(member, dest)
    return len(entries)


def create(sources: list[Path], archive: Path) -> int:
    count = 0
    if archive.suffix.lower() == ".zip":
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
            for src in sources:
                for file in ([src] if src.is_file() else sorted(p for p in src.rglob("*") if p.is_file())):
                    zf.write(file, file.relative_to(src.parent))
                    count += 1
    else:
        with tarfile.open(archive, "w:gz") as tf:
            for src in sources:
                tf.add(src, arcname=src.name)
                count += 1
    return count


class Archive:
    def __init__(self, path: str = "") -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Archives")
        self.root.geometry("700x520")
        bar = ttk.Frame(self.root)
        bar.pack(fill="x", padx=10, pady=8)
        for text, cmd in (("Ouvrir…", self.open), ("Extraire ici…", self.extract), ("Créer un .zip…", lambda: self.create(".zip")), ("Créer un .tar.gz…", lambda: self.create(".tar.gz"))):
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=3)
        self.tree = ttk.Treeview(self.root, columns=("size",), show="tree headings")
        self.tree.heading("#0", text="Nom")
        self.tree.heading("size", text="Taille")
        self.tree.column("#0", width=480)
        self.tree.column("size", width=110, anchor="e")
        self.tree.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.path: Path | None = None
        if path:
            self.load(Path(path))

    def open(self) -> None:
        name = filedialog.askopenfilename(filetypes=[("Archives", "*.zip *.tar *.gz *.tgz *.tar.gz"), ("Tous", "*")])
        if name:
            self.load(Path(name))

    def load(self, path: Path) -> None:
        try:
            entries = list_archive(path)
        except (ValueError, OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
            messagebox.showerror("Archives", f"Impossible de lire l'archive : {exc}")
            return
        self.path = path
        self.root.title(f"{path.name} - Archives")
        self.tree.delete(*self.tree.get_children())
        for name, size in entries:
            self.tree.insert("", "end", text=name, values=(f"{size} o",))

    def extract(self) -> None:
        if not self.path:
            return
        dest = filedialog.askdirectory(title="Extraire dans…")
        if not dest:
            return
        try:
            count = extract(self.path, Path(dest))
        except (ValueError, OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
            messagebox.showerror("Archives", str(exc))
            return
        messagebox.showinfo("Archives", f"{count} élément(s) extrait(s).")

    def create(self, suffix: str) -> None:
        names = filedialog.askopenfilenames(title="Choisis les fichiers à archiver")
        if not names:
            return
        target = filedialog.asksaveasfilename(defaultextension=suffix)
        if target:
            try:
                count = create([Path(n) for n in names], Path(target))
            except OSError as exc:
                messagebox.showerror("Archives", str(exc))
                return
            messagebox.showinfo("Archives", f"{count} élément(s) archivé(s).")


def run(arg: str = "") -> None:
    Archive(arg).root.mainloop()
