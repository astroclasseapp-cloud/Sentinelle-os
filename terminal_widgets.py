"""Petits composants d'interface au style terminal."""

from __future__ import annotations

import tkinter as tk
from datetime import datetime

SPINNER = ("|", "/", "-", "\\")


class TerminalProgress(tk.Label):
    """Barre en caractères ; la durée totale d'un scan n'étant pas connue, elle défile."""

    WIDTH = 48

    def __init__(self, parent: tk.Widget, **options: object) -> None:
        super().__init__(parent, anchor="w", **options)
        self._job: str | None = None
        self._step = 0
        self.stop()

    def _draw(self) -> None:
        position = self._step % (self.WIDTH - 7)
        bar = "░" * position + "█" * 7 + "░" * (self.WIDTH - 7 - position)
        self.configure(text=f":: analyse en cours  [{bar}] {SPINNER[self._step % 4]}")
        self._step += 1
        self._job = self.after(90, self._draw)

    def start(self, _interval: int = 0) -> None:
        if self._job is None:
            self._draw()

    def stop(self) -> None:
        if self._job is not None:
            self.after_cancel(self._job)
            self._job = None
        self.configure(text=f":: en attente        [{'░' * self.WIDTH}]")


class Console(tk.Text):
    """Journal en lecture seule, limité pour ne pas grossir pendant un long scan."""

    MAX_LINES = 200

    def __init__(self, parent: tk.Widget, colors: dict[str, str], **options: object) -> None:
        super().__init__(
            parent, state="disabled", wrap="none", relief="flat",
            cursor="arrow", **options,
        )
        for tag, color in colors.items():
            self.tag_configure(tag, foreground=color)

    def clear(self) -> None:
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.configure(state="disabled")

    def log(self, message: str, tag: str = "info") -> None:
        label = {"ok": "[  OK  ]", "warn": "[ WARN ]", "error": "[FAILED]"}.get(tag, "[ INFO ]")
        self.configure(state="normal")
        if self.get("1.0", "end-1c"):
            self.insert("end", "\n")
        self.insert("end", f"{datetime.now():%H:%M:%S} ", "time")
        self.insert("end", label, tag)
        self.insert("end", " " + " ".join(message.split()))
        excess = int(self.index("end-1c").split(".")[0]) - self.MAX_LINES
        if excess > 0:
            self.delete("1.0", f"{excess + 1}.0")
        self.see("end")
        self.configure(state="disabled")
