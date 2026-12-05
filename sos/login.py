"""Écran de connexion graphique (mot de passe facultatif, voir config.py)."""

from __future__ import annotations

import time
import tkinter as tk
from typing import Callable

from . import NAME, VERSION
from .config import OsConfig
from .theme import ACCENT, BG, DIM, LOGO, MONO, MUTED, TEXT


class LoginScreen(tk.Frame):
    def __init__(self, parent: tk.Misc, config: OsConfig, on_success: Callable[[], None], locked: bool = False, user: str = "robin") -> None:
        super().__init__(parent, bg=BG)
        self.config_ = config
        self.on_success = on_success
        self.failures = 0
        self._blocked_until = 0.0
        self.password = tk.StringVar()
        self.message = tk.StringVar()
        box = tk.Frame(self, bg=BG)
        box.place(relx=0.5, rely=0.42, anchor="center")
        tk.Label(box, text="\n".join(LOGO), bg=BG, fg=ACCENT, font=(MONO, 16, "bold")).pack()
        tk.Label(box, text=f"\n{NAME} {VERSION}", bg=BG, fg=TEXT, font=(MONO, 14, "bold")).pack()
        tk.Label(
            box, text=("session verrouillée" if locked else "tty1") + f" — {config.username or user}",
            bg=BG, fg=MUTED, font=(MONO, 10),
        ).pack(pady=(0, 14))
        row = tk.Frame(box, bg=BG)
        row.pack()
        tk.Label(row, text="Password: ", bg=BG, fg=ACCENT, font=(MONO, 11, "bold")).pack(side="left")
        self.entry = tk.Entry(
            row, textvariable=self.password, show="•", bg=BG, fg=TEXT, insertbackground=ACCENT,
            relief="flat", font=(MONO, 11), width=22, highlightthickness=1,
            highlightbackground=DIM, highlightcolor=ACCENT,
        )
        self.entry.pack(side="left")
        self.entry.bind("<Return>", self.submit)
        tk.Label(box, textvariable=self.message, bg=BG, fg=TEXT, font=(MONO, 10)).pack(pady=8)
        if not config.has_password:
            self.message.set("Aucun mot de passe : Entrée pour ouvrir la session")
        self.entry.focus_set()
        self.bind("<Map>", lambda _e: self.entry.focus_set())

    def submit(self, _event: tk.Event | None = None) -> str:
        remaining = self._blocked_until - time.monotonic()
        if remaining > 0:
            self.message.set(f"Patiente {remaining:.0f} s…")
            return "break"
        if self.config_.check_password(self.password.get()):
            self.on_success()
            return "break"
        self.failures += 1
        self._blocked_until = time.monotonic() + min(30, 2 ** min(self.failures, 5) / 2)
        self.password.set("")
        self.message.set("Login incorrect")
        return "break"
