"""Éditeur de texte simple (Ctrl+S enregistre, Ctrl+O ouvre)."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

from ..context import AppContext
from ..theme import ACCENT, ALT, BG, HOVER, MONO, MUTED, TEXT

MAX_BYTES = 2 * 1024 * 1024


def decode_text(data: bytes) -> tuple[str, str]:
    """Décode sans rien perdre : UTF-8 (avec ou sans BOM), sinon cp1252 (ANSI Windows)."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace"), "utf-8-sig"
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace"), "cp1252"


class EditorApp(tk.Frame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, bg=BG)
        self.ctx = ctx
        self.path: Path | None = None
        self.encoding = "utf-8"
        self.newline = "\n"
        self.status = tk.StringVar(value="")
        bar = tk.Frame(self, bg=ALT)
        bar.pack(fill="x")
        for label, command in (("Ouvrir", self.open_dialog), ("Enregistrer", self.save), ("Enregistrer sous", self.save_as)):
            button = tk.Button(
                bar, text=label, command=command, bg=ALT, fg=TEXT, relief="flat",
                activebackground=HOVER, activeforeground=TEXT, font=(MONO, 9), padx=8,
            )
            button.pack(side="left")
        tk.Label(bar, textvariable=self.status, bg=ALT, fg=MUTED, font=(MONO, 9)).pack(side="right", padx=8)
        self.text = tk.Text(
            self, bg=BG, fg=TEXT, insertbackground=ACCENT, font=(MONO, 10), relief="flat",
            highlightthickness=0, undo=True, wrap="none", padx=8, pady=6, selectbackground=HOVER,
        )
        scroll_y = tk.Scrollbar(self, command=self.text.yview, bg=ALT, troughcolor=BG)
        self.text.configure(yscrollcommand=scroll_y.set)
        scroll_y.pack(side="right", fill="y")
        self.text.pack(fill="both", expand=True)
        self.text.bind("<<Modified>>", self._modified)
        self.text.bind("<Control-s>", lambda _e: (self.save(), "break")[1])
        self.text.bind("<Control-o>", lambda _e: (self.open_dialog(), "break")[1])
        if ctx.extra.get("path"):
            self.load(Path(ctx.extra["path"]))
        else:
            self._refresh_title()

    def focus_main(self) -> None:
        self.text.focus_set()

    def handle_request(self, extra: dict) -> None:
        if extra.get("path") and self._confirm_discard():
            self.load(Path(extra["path"]))

    # --- état ------------------------------------------------------------------
    @property
    def dirty(self) -> bool:
        return bool(self.text.edit_modified())

    def _modified(self, _event: tk.Event) -> None:
        self._refresh_title()

    def _refresh_title(self) -> None:
        name = self.path.name if self.path else "sans titre"
        self.ctx.set_title(f"Éditeur — {name}{' *' if self.dirty else ''}")

    # --- fichiers --------------------------------------------------------------
    def load(self, path: Path) -> bool:
        try:
            if path.stat().st_size > MAX_BYTES:
                self.status.set("fichier trop gros (> 2 Mo)")
                return False
            data = path.read_bytes()
        except OSError as error:
            self.status.set(f"lecture impossible : {error.strerror or error}")
            return False
        if b"\x00" in data[:4096]:
            self.status.set("fichier binaire : non ouvert")
            return False
        content, self.encoding = decode_text(data)
        self.newline = "\r\n" if "\r\n" in content else "\n"
        content = content.replace("\r\n", "\n")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", content)
        self.text.edit_reset()
        self.text.edit_modified(False)
        self.path = path
        self.status.set(str(path))
        self._refresh_title()
        return True

    def open_dialog(self) -> None:
        if not self._confirm_discard():
            return
        chosen = filedialog.askopenfilename(parent=self)
        if chosen:
            self.load(Path(chosen))

    def save(self) -> bool:
        if self.path is None:
            return self.save_as()
        return self._write(self.path)

    def save_as(self) -> bool:
        chosen = filedialog.asksaveasfilename(parent=self)
        return bool(chosen) and self._write(Path(chosen))

    def _write(self, path: Path) -> bool:
        content = self.text.get("1.0", "end-1c").replace("\n", self.newline)
        try:
            try:
                data = content.encode(self.encoding)
            except UnicodeEncodeError:  # caractères absents de l'ancien encodage : on passe en UTF-8
                self.encoding = "utf-8-sig" if self.encoding == "utf-8-sig" else "utf-8"
                data = content.encode(self.encoding)
            path.write_bytes(data)
        except OSError as error:
            messagebox.showerror("Enregistrement impossible", str(error), parent=self)
            return False
        self.path = path
        self.text.edit_modified(False)
        self.status.set(f"enregistré : {path}")
        self._refresh_title()
        return True

    def _confirm_discard(self) -> bool:
        if not self.dirty:
            return True
        answer = messagebox.askyesnocancel(
            "Modifications non enregistrées",
            "Enregistrer les modifications ?", parent=self,
        )
        if answer is None:
            return False
        return self.save() if answer else True

    def request_close(self) -> bool:
        """Renvoie True si la fermeture est gérée ici (annulée)."""
        return not self._confirm_discard()
