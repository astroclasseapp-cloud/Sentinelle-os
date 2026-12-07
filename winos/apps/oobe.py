"""Première configuration de Sentinelle OS (style installateur) : langue, fuseau horaire, compte, stockage.

Affichée une seule fois, avant le bureau (start-session la lance tant que « oobe_done » n'est pas vrai dans la configuration).
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tkinter as tk
from tkinter import messagebox, ttk

from .. import storage
from ..style import init_app, load_config, save_config
from .settings import list_timezones

KEYBOARDS = {"Français (AZERTY)": "fr", "Français (Belgique)": "be", "English (US)": "us", "English (UK)": "gb", "Deutsch (QWERTZ)": "de", "Español": "es", "Italiano": "it"}
STEPS = ("Langue et clavier", "Fuseau horaire", "Votre compte", "Stockage", "Terminé")


def validate_name(name: str) -> str | None:
    name = name.strip()
    if not name:
        return "Entre un nom d'utilisateur."
    if len(name) > 32 or not re.fullmatch(r"[A-Za-zÀ-ÿ0-9 ._-]+", name):
        return "Le nom peut contenir des lettres, chiffres, espaces, point, tiret et tiret bas (32 caractères au plus)."
    return None


def validate_password(password: str, confirm: str) -> str | None:
    """Un mot de passe vide est permis (session sans verrouillage) ; sinon 4 caractères au moins."""
    if password != confirm:
        return "Les deux mots de passe ne sont pas identiques."
    if password and len(password) < 4:
        return "Le mot de passe doit faire au moins 4 caractères (ou reste vide)."
    return None


def hash_password(password: str, salt: bytes | None = None) -> str:
    if not password:
        return ""
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"pbkdf2${salt.hex()}${digest.hex()}"


def check_password(password: str, stored: str) -> bool:
    if not stored:
        return True
    try:
        _, salt, digest = stored.split("$")
    except ValueError:
        return False
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 200_000).hex() == digest


def build_config(config: dict, keyboard: str, timezone: str, username: str, password: str) -> dict:
    out = dict(config)
    out.update(keyboard=keyboard, timezone=timezone, username=username.strip(), password_hash=hash_password(password), oobe_done=True)
    return out


class Wizard:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Bienvenue dans Sentinelle OS")
        self.c = self.theme.colors
        self.root.geometry("820x520+%d+%d" % ((self.root.winfo_screenwidth() - 820) // 2, max(0, (self.root.winfo_screenheight() - 520) // 2)))
        self.root.focus_force()
        self.root.configure(bg=self.c["bg"])
        self.step = 0
        self.config = load_config()
        side = tk.Frame(self.root, bg=self.c["surface"], width=220)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Label(side, text="Sentinelle OS", bg=self.c["surface"], fg=self.c["text"], font=self.theme.fonts["title"]).pack(anchor="w", padx=20, pady=(24, 18))
        self.markers = []
        for name in STEPS:
            label = tk.Label(side, text="   " + name, bg=self.c["surface"], fg=self.c["sub"], font=self.theme.fonts["body"], anchor="w")
            label.pack(fill="x", padx=12, pady=5)
            self.markers.append(label)
        self.area = tk.Frame(self.root, bg=self.c["bg"])
        self.area.pack(side="left", fill="both", expand=True, padx=28, pady=22)
        nav = tk.Frame(self.area, bg=self.c["bg"])
        nav.pack(side="bottom", fill="x")
        self.next_btn = ttk.Button(nav, text="Suivant ›", command=self.next)
        self.next_btn.pack(side="right")
        self.back_btn = ttk.Button(nav, text="‹ Précédent", command=self.back)
        self.back_btn.pack(side="right", padx=8)
        self.page = tk.Frame(self.area, bg=self.c["bg"])
        self.page.pack(fill="both", expand=True)
        self.keyboard = tk.StringVar(value="Français (AZERTY)")
        self.timezone = tk.StringVar(value=self.config.get("timezone") or "Europe/Paris")
        self.name = tk.StringVar(value=self.config.get("username") or "")
        self.pw = tk.StringVar()
        self.pw2 = tk.StringVar()
        self.show()

    def heading(self, title: str, text: str) -> None:
        tk.Label(self.page, text=title, bg=self.c["bg"], fg=self.c["text"], font=self.theme.fonts["big"]).pack(anchor="w")
        tk.Label(self.page, text=text, bg=self.c["bg"], fg=self.c["sub"], font=self.theme.fonts["body"], justify="left", wraplength=520).pack(anchor="w", pady=(4, 16))

    def show(self) -> None:
        for child in self.page.winfo_children():
            child.destroy()
        for i, marker in enumerate(self.markers):
            marker.configure(fg=self.c["text"] if i == self.step else self.c["sub"], text=("▶ " if i == self.step else "   ") + STEPS[i])
        self.back_btn.configure(state="normal" if 0 < self.step < len(STEPS) - 1 else "disabled")
        self.next_btn.configure(text="Terminer" if self.step == len(STEPS) - 1 else "Suivant ›")
        getattr(self, f"page_{self.step}")()

    def page_0(self) -> None:
        self.heading("Langue et clavier", "Choisis la disposition de ton clavier. Elle s'applique tout de suite.")
        box = ttk.Combobox(self.page, textvariable=self.keyboard, values=list(KEYBOARDS), state="readonly", width=34)
        box.pack(anchor="w")
        box.bind("<<ComboboxSelected>>", lambda _e: self.apply_keyboard())
        tk.Entry(self.page, bg=self.c["input"], fg=self.c["text"], insertbackground=self.c["text"], relief="flat", width=36).pack(anchor="w", pady=14, ipady=5)
        tk.Label(self.page, text="↑ Tape ici pour tester ton clavier.", bg=self.c["bg"], fg=self.c["sub"], font=self.theme.fonts["small"]).pack(anchor="w")

    def apply_keyboard(self) -> None:
        code = KEYBOARDS.get(self.keyboard.get(), "fr")
        try:
            subprocess.run(["setxkbmap", code], timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass

    def page_1(self) -> None:
        self.heading("Fuseau horaire", "Sert à afficher la bonne heure dans la barre des tâches et le calendrier.")
        ttk.Combobox(self.page, textvariable=self.timezone, values=list_timezones(), width=34).pack(anchor="w")

    def page_2(self) -> None:
        self.heading("Ton compte", "Le nom s'affiche dans le menu Démarrer. Le mot de passe est facultatif ; laisse vide pour ouvrir la session directement.")
        for label, var, hide in (("Nom d'utilisateur", self.name, ""), ("Mot de passe", self.pw, "•"), ("Confirmer le mot de passe", self.pw2, "•")):
            tk.Label(self.page, text=label, bg=self.c["bg"], fg=self.c["text"], font=self.theme.fonts["body"]).pack(anchor="w")
            tk.Entry(self.page, textvariable=var, show=hide, bg=self.c["input"], fg=self.c["text"], insertbackground=self.c["text"], relief="flat", width=34).pack(anchor="w", pady=(2, 12), ipady=5)

    def page_3(self) -> None:
        if storage.is_persistent():
            self.heading("Stockage", "Un disque de données est déjà branché : tes fichiers et programmes seront conservés. Rien à faire.")
            return
        self.heading("Stockage", "Sans disque de données, tout ce que tu installes ou enregistres disparaît à l'extinction. "
                     "Ajoute un disque vide d'au moins 4 Go à la machine virtuelle, puis prépare-le ici (tu pourras le faire plus tard dans Paramètres > Système > Stockage).")
        ttk.Button(self.page, text="Préparer un disque maintenant…", command=self.setup_disk).pack(anchor="w")

    def setup_disk(self) -> None:
        candidates = [d for d in storage.list_disks() if storage.check_formattable(d) is None]
        if not candidates:
            messagebox.showinfo("Stockage", "Aucun disque vide d'au moins 4 Go détecté.", parent=self.root)
            return
        disk = candidates[0]
        if messagebox.askyesno("Stockage", f"Formater {disk.path} ({disk.human_size}) ? Tout son contenu sera effacé.", parent=self.root):
            problem = storage.format_disk(disk)
            messagebox.showerror("Stockage", problem, parent=self.root) if problem else messagebox.showinfo("Stockage", "Disque prêt : redémarre pour l'utiliser.", parent=self.root)

    def page_4(self) -> None:
        self.heading("Tout est prêt", f"Bienvenue, {self.name.get().strip() or 'toi'} ! Clique sur Terminer pour ouvrir ton bureau.")

    def back(self) -> None:
        self.step = max(0, self.step - 1)
        self.show()

    def next(self) -> None:
        if self.step == 2:
            problem = validate_name(self.name.get()) or validate_password(self.pw.get(), self.pw2.get())
            if problem:
                messagebox.showwarning("Compte", problem, parent=self.root)
                return
        if self.step == len(STEPS) - 1:
            save_config(build_config(self.config, KEYBOARDS.get(self.keyboard.get(), "fr"), self.timezone.get(), self.name.get(), self.pw.get()))
            self.root.destroy()
            return
        self.step += 1
        self.show()


def run(arg: str = "") -> None:
    Wizard().root.mainloop()
