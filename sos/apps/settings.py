"""Réglages de Sentinelle OS."""

from __future__ import annotations

import dataclasses
import sys
import tkinter as tk

from .. import config as config_module
from .. import startup
from ..context import AppContext
from ..theme import ACCENT, ALT, BG, HOVER, MONO, MUTED, TEXT


class SettingsApp(tk.Frame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, bg=BG)
        self.ctx = ctx
        config = ctx.config
        self.vars = {
            "autostart_sentinelle": tk.BooleanVar(value=config.autostart_sentinelle),
            "boot_animation": tk.BooleanVar(value=config.boot_animation),
            "fullscreen": tk.BooleanVar(value=config.fullscreen),
            "tiling": tk.BooleanVar(value=config.tiling),
            "tray_enabled": tk.BooleanVar(value=config.tray_enabled),
            "close_to_tray": tk.BooleanVar(value=config.close_to_tray),
            "start_with_windows": tk.BooleanVar(value=startup.is_registered() or config.start_with_windows),
        }
        self.username = tk.StringVar(value=config.username)
        self.password = tk.StringVar()
        self.confirm = tk.StringVar()
        self.message = tk.StringVar()

        box = tk.Frame(self, bg=BG)
        box.pack(fill="both", expand=True, padx=16, pady=12)
        tk.Label(box, text="Session", bg=BG, fg=ACCENT, font=(MONO, 10, "bold")).pack(anchor="w")
        for key, label in (
            ("autostart_sentinelle", "Lancer Sentinelle (protection) à l'ouverture de session"),
            ("boot_animation", "Animation de démarrage"),
            ("fullscreen", "Démarrer en plein écran"),
            ("tiling", "Mosaïque par défaut (fenêtres tuilées)"),
            ("tray_enabled", "Icône dans la zone de notification (notifications de l'IA)"),
            ("close_to_tray", "La croix réduit en arrière-plan au lieu de quitter"),
            ("start_with_windows", "Démarrer avec le système (en arrière-plan)"),
        ):
            tk.Checkbutton(
                box, text=label, variable=self.vars[key], bg=BG, fg=TEXT, selectcolor=BG,
                activebackground=BG, activeforeground=ACCENT, font=(MONO, 10),
            ).pack(anchor="w")
        self._field(box, "Nom d'utilisateur affiché", self.username, "")
        tk.Label(box, text="\nMot de passe de l'écran de connexion", bg=BG, fg=ACCENT, font=(MONO, 10, "bold")).pack(anchor="w")
        tk.Label(
            box, bg=BG, fg=MUTED, font=(MONO, 9), justify="left", wraplength=560,
            text=("Facultatif. Il ne protège que l'écran de connexion de Sentinelle OS, "
                  "pas la session Windows. Le bouton « Retirer » l'efface."),
        ).pack(anchor="w")
        self._field(box, "Nouveau mot de passe", self.password, "•")
        self._field(box, "Confirmation", self.confirm, "•")
        tk.Button(
            box, text="Enregistrer", command=self.save, bg=ACCENT, fg=BG, relief="flat",
            activebackground=HOVER, activeforeground=TEXT, font=(MONO, 10, "bold"), padx=14,
        ).pack(anchor="w", pady=(12, 4))
        tk.Button(
            box, text="Retirer le mot de passe", command=self.clear_password, bg=ALT, fg=TEXT,
            relief="flat", activebackground=HOVER, activeforeground=TEXT, font=(MONO, 9),
        ).pack(anchor="w")
        tk.Label(box, textvariable=self.message, bg=BG, fg=MUTED, font=(MONO, 9)).pack(anchor="w")
        ctx.set_title("Réglages")

    def _field(self, parent: tk.Misc, label: str, variable: tk.StringVar, show: str) -> None:
        row = tk.Frame(parent, bg=BG)
        row.pack(anchor="w", pady=2)
        tk.Label(row, text=label, bg=BG, fg=TEXT, width=28, anchor="w", font=(MONO, 10)).pack(side="left")
        tk.Entry(
            row, textvariable=variable, show=show, bg=ALT, fg=TEXT, insertbackground=ACCENT,
            relief="flat", font=(MONO, 10), width=24,
        ).pack(side="left")

    def save(self) -> None:
        config = self.ctx.config
        if self.password.get() != self.confirm.get():
            self.message.set("Les deux mots de passe ne correspondent pas.")
            return
        before = dataclasses.replace(config)
        for key, variable in self.vars.items():
            setattr(config, key, bool(variable.get()))
        config.username = self.username.get().strip()[:24]
        note = ""
        if self.password.get():
            config.set_password(self.password.get())
            note = " Mot de passe défini."
        try:
            config_module.save(config)
        except OSError as error:
            for item in dataclasses.fields(config):  # rien n'a été enregistré : on annule aussi en mémoire
                setattr(config, item.name, getattr(before, item.name))
            self.message.set(f"Enregistrement impossible : {error.strerror or error}")
            return
        if config.start_with_windows:
            applied = startup.register()
        else:
            applied = startup.unregister()
        if sys.platform == "win32" and not applied:
            note += " (le démarrage avec Windows n'a pas pu être modifié)"
        self.password.set("")
        self.confirm.set("")
        self.message.set("Réglages enregistrés." + note)

    def clear_password(self) -> None:
        self.ctx.config.set_password("")
        try:
            config_module.save(self.ctx.config)
        except OSError as error:
            self.message.set(f"Enregistrement impossible : {error.strerror or error}")
            return
        self.message.set("Mot de passe retiré.")
