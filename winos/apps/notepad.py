"""Bloc-notes : édition de texte avec ouvrir/enregistrer, rechercher, police, retour à la ligne."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

from ..style import init_app


class Notepad:
    def __init__(self, path: str = "") -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root)
        self.c = self.theme.colors
        self.path: Path | None = None
        self.root.geometry("820x560")
        self.text = tk.Text(self.root, undo=True, wrap="word", bg=self.c["surface"], fg=self.c["text"], insertbackground=self.c["text"],
                            relief="flat", font=self.theme.fonts["mono"], padx=8, pady=6, selectbackground=self.theme.accent)
        bar = tk.Scrollbar(self.root, command=self.text.yview)
        self.text.configure(yscrollcommand=bar.set)
        self.status = tk.Label(self.root, anchor="w", bg=self.c["surface2"], fg=self.c["sub"], text="Ln 1, Col 1")
        self.status.pack(side="bottom", fill="x")
        bar.pack(side="right", fill="y")
        self.text.pack(fill="both", expand=True)
        self._menu()
        self.text.bind("<<Modified>>", self._modified)
        self.text.bind("<KeyRelease>", self._cursor)
        self.text.bind("<ButtonRelease>", self._cursor)
        self.root.bind("<Control-s>", lambda _e: self.save())
        self.root.bind("<Control-o>", lambda _e: self.open())
        self.root.bind("<Control-n>", lambda _e: self.new())
        self.root.bind("<Control-f>", lambda _e: self.find())
        self.root.protocol("WM_DELETE_WINDOW", self.quit)
        self._title()
        if path:
            self.load(Path(path))

    def _menu(self) -> None:
        menubar = tk.Menu(self.root)
        file = tk.Menu(menubar, tearoff=0)
        file.add_command(label="Nouveau\tCtrl+N", command=self.new)
        file.add_command(label="Ouvrir…\tCtrl+O", command=self.open)
        file.add_command(label="Enregistrer\tCtrl+S", command=self.save)
        file.add_command(label="Enregistrer sous…", command=self.save_as)
        file.add_separator()
        file.add_command(label="Quitter", command=self.quit)
        edit = tk.Menu(menubar, tearoff=0)
        edit.add_command(label="Annuler\tCtrl+Z", command=lambda: self.text.edit_undo())
        edit.add_command(label="Rétablir", command=lambda: self.text.edit_redo())
        edit.add_separator()
        edit.add_command(label="Rechercher…\tCtrl+F", command=self.find)
        edit.add_command(label="Tout sélectionner", command=lambda: self.text.tag_add("sel", "1.0", "end-1c"))
        view = tk.Menu(menubar, tearoff=0)
        self.wrap = tk.BooleanVar(value=True)
        view.add_checkbutton(label="Retour automatique à la ligne", variable=self.wrap, command=lambda: self.text.configure(wrap="word" if self.wrap.get() else "none"))
        view.add_command(label="Police +", command=lambda: self._zoom(1))
        view.add_command(label="Police -", command=lambda: self._zoom(-1))
        menubar.add_cascade(label="Fichier", menu=file)
        menubar.add_cascade(label="Édition", menu=edit)
        menubar.add_cascade(label="Affichage", menu=view)
        self.root.configure(menu=menubar)

    def _zoom(self, delta: int) -> None:
        family, size = self.theme.mono, int(self.text.cget("font").split()[-1]) if str(self.text.cget("font")).split()[-1].lstrip("-").isdigit() else 10
        self.text.configure(font=(family, max(6, size + delta)))

    def _title(self) -> None:
        name = self.path.name if self.path else "Sans titre"
        self.root.title(("*" if self.text.edit_modified() else "") + name + " - Bloc-notes")

    def _modified(self, _e=None) -> None:
        self._title()

    def _cursor(self, _e=None) -> None:
        line, col = self.text.index("insert").split(".")
        self.status.configure(text=f"Ln {line}, Col {int(col) + 1}")

    def _confirm(self) -> bool:
        if not self.text.edit_modified():
            return True
        answer = messagebox.askyesnocancel("Bloc-notes", "Enregistrer les modifications ?")
        if answer is None:
            return False
        return self.save() if answer else True

    def new(self) -> None:
        if self._confirm():
            self.text.delete("1.0", "end")
            self.path = None
            self.text.edit_modified(False)
            self._title()

    def open(self) -> None:
        if not self._confirm():
            return
        name = filedialog.askopenfilename()
        if name:
            self.load(Path(name))

    def load(self, path: Path) -> None:
        try:
            data = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            messagebox.showerror("Bloc-notes", str(exc))
            return
        self.text.delete("1.0", "end")
        self.text.insert("1.0", data)
        self.path = path
        self.text.edit_modified(False)
        self.text.edit_reset()
        self._title()

    def save(self) -> bool:
        if self.path is None:
            return self.save_as()
        try:
            self.path.write_text(self.text.get("1.0", "end-1c"), encoding="utf-8")
        except OSError as exc:
            messagebox.showerror("Bloc-notes", str(exc))
            return False
        self.text.edit_modified(False)
        self._title()
        return True

    def save_as(self) -> bool:
        name = filedialog.asksaveasfilename(defaultextension=".txt")
        if not name:
            return False
        self.path = Path(name)
        return self.save()

    def find(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("Rechercher")
        entry = tk.Entry(win, width=30)
        entry.pack(padx=10, pady=10)
        entry.focus_set()

        def go(_e=None) -> None:
            self.text.tag_remove("found", "1.0", "end")
            needle = entry.get()
            if not needle:
                return
            start = self.text.index("insert")
            pos = self.text.search(needle, start, nocase=True, stopindex="end") or self.text.search(needle, "1.0", nocase=True)
            if pos:
                end = f"{pos}+{len(needle)}c"
                self.text.tag_add("found", pos, end)
                self.text.tag_configure("found", background=self.theme.accent, foreground="#ffffff")
                self.text.mark_set("insert", end)
                self.text.see(pos)

        entry.bind("<Return>", go)
        tk.Button(win, text="Suivant", command=go).pack(pady=(0, 10))

    def quit(self) -> None:
        if self._confirm():
            self.root.destroy()


def run(arg: str = "") -> None:
    Notepad(arg).root.mainloop()
