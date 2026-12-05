"""Écran de démarrage décoratif dans le style d'une console Linux (systemd)."""

from __future__ import annotations

import platform
import tkinter as tk
from typing import Callable

# (type, texte, délai en millisecondes avant la ligne suivante)
SEQUENCE: tuple[tuple[str, str, int], ...] = (
    ("text", ":: running early hook [udev]", 120),
    ("text", "Starting systemd-udevd version 256-1-sentinelle", 180),
    ("text", ":: running hook [udev]", 80),
    ("text", ":: Triggering uevents...", 260),
    ("text", ":: performing fsck on '/dev/sentinelle'", 140),
    ("text", "sentinelle: clean", 120),
    ("text", ":: mounting '/dev/sentinelle' on real root", 220),
    ("text", "", 60),
    ("text", "Welcome to Sentinelle Linux (interface) !", 300),
    ("text", "", 60),
    ("ok", "Created slice Slice /system/sentinelle.", 60),
    ("ok", "Reached target Local File Systems.", 90),
    ("run", "Starting Journal local...", 120),
    ("ok", "Started Journal local.", 70),
    ("run", "Starting Moteur d'analyse...", 160),
    ("ok", "Started Moteur d'analyse (à la demande).", 80),
    ("ok", "Listening on Règles locales.", 60),
    ("ok", "Listening on Base de signatures.", 60),
    ("run", "Starting Quarantaine...", 130),
    ("ok", "Started Quarantaine.", 60),
    ("ok", "Reached target Historique des analyses.", 70),
    ("warn", "Protection en temps réel non incluse : garde Defender actif.", 450),
    ("ok", "Started Interface terminal.", 80),
    ("ok", "Reached target Graphical Interface.", 400),
)


class BootScreen(tk.Frame):
    def __init__(
        self,
        parent: tk.Misc,
        font: tuple,
        on_done: Callable[[], None],
        sequence: tuple[tuple[str, str, int], ...] | None = None,
        title: str = "Sentinelle Linux",
        login: str = "sentinelle login: ",
        user: str = "root",
        note: str = "  (connexion automatique)",
        speed: float = 1.0,
    ) -> None:
        super().__init__(parent, bg="#000000")
        self.on_done = on_done
        self.sequence = SEQUENCE if sequence is None else sequence
        self.title = title
        self.login = login
        self.user = user
        self.note = note
        self.speed = max(0.05, speed)
        self.finished = False
        self._job: str | None = None
        self.text = tk.Text(
            self, bg="#000000", fg="#ffffff", font=font, relief="flat",
            highlightthickness=0, cursor="none", wrap="none",
        )
        self.text.pack(fill="both", expand=True, padx=8, pady=6)
        self.text.tag_configure("ok", foreground="#1e9bf0")
        self.text.tag_configure("warn", foreground="#ffffff")
        for widget in (self, self.text):
            widget.bind("<Key>", self.skip)
            widget.bind("<Button-1>", self.skip)
        self.text.focus_set()
        self._job = self.after(250, self._line, 0)

    def _write(self, value: str, tag: str = "") -> None:
        self.text.configure(state="normal")
        self.text.insert("end", value, tag)
        self.text.see("end")
        self.text.configure(state="disabled")

    def _line(self, index: int) -> None:
        if index == len(self.sequence):
            host = platform.system() or "local"
            self._write(f"\n{self.title} ({host}) (tty1)\n\n{self.login}")
            self._job = self.after(int(350 * self.speed), self._type, self.user, 0)
            return
        kind, message, delay = self.sequence[index]
        if kind == "ok":
            self._write("[")
            self._write("  OK  ", "ok")
            self._write("] ")
        elif kind == "warn":
            self._write("[")
            self._write(" WARN ", "warn")
            self._write("] ")
        elif kind == "run":
            self._write("         ")
        self._write(message + "\n")
        self._job = self.after(max(1, int(delay * self.speed)), self._line, index + 1)

    def _type(self, word: str, position: int) -> None:
        if position < len(word):
            self._write(word[position])
            self._job = self.after(
                max(1, int(110 * self.speed)), self._type, word, position + 1
            )
        else:
            self._write(self.note + "\n")
            self._job = self.after(int(600 * self.speed), self.skip)

    def skip(self, _event: tk.Event | None = None) -> str:
        """Termine le démarrage (touche, clic ou fin de séquence)."""
        if not self.finished:
            self.finished = True
            if self._job is not None:
                self.after_cancel(self._job)
            self.after_idle(self.on_done)
        return "break"
