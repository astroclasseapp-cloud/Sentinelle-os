"""À propos : infos du système et raccourcis clavier."""

from __future__ import annotations

import tkinter as tk

from .. import NAME, VERSION
from ..context import AppContext
from ..shell import Shell, strip_markup
from ..theme import ACCENT, BG, MONO, MUTED, TEXT

SHORTCUTS = (
    ("Alt+Espace / F1", "lanceur d'applications"),
    ("Alt+Entrée", "nouveau terminal"),
    ("Alt+1…4  ou  Alt+←/→", "changer d'espace de travail"),
    ("Alt+Ctrl+1…4  ou  Alt+Ctrl+←/→", "envoyer la fenêtre vers un autre espace"),
    ("Alt+J / Alt+K  (ou Alt+N)", "fenêtre suivante / précédente"),
    ("Alt+T", "mosaïque ⇄ fenêtres libres (espace courant)"),
    ("Alt+F", "agrandir / restaurer la fenêtre"),
    ("Alt+Q", "fermer la fenêtre"),
    ("Alt+L", "verrouiller la session"),
    ("F11", "plein écran"),
)

LIMITS = (
    "Sentinelle OS est un bureau qui tourne SUR Windows : il n'a pas de noyau, de pilotes ni de "
    "démarrage propres, et ne remplace pas Windows. Le démarrage affiché est une animation ; "
    "le mot de passe (facultatif) ne protège que cet écran de connexion. "
    "Sentinelle y fonctionne comme sur Windows, avec les mêmes limites : aucun antivirus ne "
    "détecte tout, et la protection réagit après coup."
)


class AboutApp(tk.Frame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, bg=BG)
        shell = Shell(ctx.kernel, user=ctx.config.username or "robin")
        text = tk.Text(
            self, bg=BG, fg=TEXT, font=(MONO, 10), relief="flat", highlightthickness=0,
            wrap="word", padx=14, pady=10, cursor="arrow",
        )
        text.pack(fill="both", expand=True)
        text.tag_configure("h", foreground=ACCENT, font=(MONO, 10, "bold"))
        text.tag_configure("m", foreground=MUTED)
        text.insert("end", f"{NAME} {VERSION}\n\n", "h")
        text.insert("end", strip_markup(shell.run("neofetch").text) + "\n")
        text.insert("end", "Raccourcis\n", "h")
        for keys, meaning in SHORTCUTS:
            text.insert("end", f"  {keys:<34}", "m")
            text.insert("end", f"{meaning}\n")
        text.insert("end", "\nLimites\n", "h")
        text.insert("end", LIMITS + "\n")
        text.configure(state="disabled")
