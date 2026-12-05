"""Cycle de vie : démarrage → connexion → bureau → fermeture / redémarrage."""

from __future__ import annotations

import os
import platform
from pathlib import Path
import tkinter as tk
from typing import Callable

from boot_screen import BootScreen

from . import NAME, VERSION, sysinfo
from .apps.terminal import default_user
from .config import OsConfig, load
from .desktop import Desktop
from .kernel import Kernel
from .login import LoginScreen
from .theme import BG, MONO


def boot_sequence() -> tuple[tuple[str, str, int], ...]:
    """Lignes de démarrage : les valeurs (CPU, mémoire, Python…) sont réelles, le déroulé est décoratif."""
    memory = sysinfo.memory()
    ram = sysinfo.format_size(memory[1]) if memory else "n/d"
    return (
        ("text", f":: {NAME} {VERSION} — démarrage de la couche logicielle", 160),
        ("text", f":: base : {sysinfo.os_name()} ({platform.machine() or 'n/d'})", 120),
        ("text", f":: processeurs logiques : {os.cpu_count() or 'n/d'} · mémoire : {ram}", 140),
        ("text", f":: interpréteur : Python {platform.python_version()}", 120),
        ("text", "", 80),
        ("ok", "Reached target Local File Systems.", 90),
        ("ok", "Started Journal du noyau logique (dmesg).", 80),
        ("run", "Starting Registre d'applications...", 130),
        ("ok", "Started Registre d'applications.", 70),
        ("run", "Starting Gestionnaire de fenêtres...", 150),
        ("ok", "Started Gestionnaire de fenêtres (flottant + mosaïque).", 90),
        ("ok", "Started Terminal sosh.", 60),
        ("run", "Starting Sentinelle (moteur d'analyse, garde, autopilote)...", 200),
        ("ok", "Started Sentinelle — chargé à l'ouverture de session.", 90),
        ("ok", "Reached target Graphical Interface.", 350),
    )


class Session:
    def __init__(
        self, root: tk.Tk, config: OsConfig | None = None, windowed: bool = False,
        speed: float = 1.0, autostart: bool | None = None, background: bool = False,
    ) -> None:
        self.root = root
        self.config = config or load()
        self.windowed = windowed
        self.speed = speed
        self.autostart = autostart
        self.background = background
        self.screen: tk.Misc | None = None
        self.desktop: Desktop | None = None
        root.title(NAME)
        root.configure(bg=BG)
        if os.environ.get("SENTINELLE_LIVE") == "1":
            # Système live : pas de gestionnaire de fenêtres, le bureau prend tout l'écran lui-même.
            width, height = root.winfo_screenwidth(), root.winfo_screenheight()
            root.overrideredirect(True)
            root.geometry(f"{width}x{height}+0+0")
            root.after(200, root.focus_force)
        elif windowed or not self.config.fullscreen:
            width, height = root.winfo_screenwidth(), root.winfo_screenheight()
            root.geometry(f"{min(1440, width - 80)}x{min(900, height - 100)}+40+30")
        else:
            try:
                root.attributes("-fullscreen", True)
            except tk.TclError:
                root.geometry("1280x800")
        root.protocol("WM_DELETE_WINDOW", self.close_requested)

    # --- étapes ---------------------------------------------------------------------
    def _swap(self, widget_factory: Callable[[], tk.Misc]) -> None:
        if self.screen is not None:
            self.screen.destroy()
        self.screen = widget_factory()

    def start(self) -> None:
        if self.background:
            self.open_desktop()  # démarrage avec Windows : pas d'animation, la fenêtre reste cachée
        elif self.config.boot_animation:
            self.boot()
        else:
            self.login()

    def boot(self) -> None:
        def build() -> tk.Misc:
            screen = BootScreen(
                self.root, (MONO, 11), self.login, sequence=boot_sequence(),
                title=NAME, login=f"{sysinfo.hostname().lower()} login: ",
                user=self.config.username or default_user(), note="", speed=self.speed,
            )
            screen.pack(fill="both", expand=True)
            return screen

        self._swap(build)

    def login(self) -> None:
        if not self.config.has_password:
            self.open_desktop()
            return

        def build() -> tk.Misc:
            screen = LoginScreen(self.root, self.config, self.open_desktop, user=default_user())
            screen.pack(fill="both", expand=True)
            return screen

        self._swap(build)

    def open_desktop(self) -> None:
        if self.screen is not None:
            self.screen.destroy()
            self.screen = None
        kernel = Kernel()
        self.desktop = Desktop(self.root, kernel, self.config, self.session_ended)
        flag = self.config.autostart_sentinelle if self.autostart is None else self.autostart
        if flag or self.background:
            self.root.after(300, self.desktop.autostart)
        if self.background:
            self.root.after(50, lambda: self.desktop.hide_window(quiet=True) if self.desktop else None)
            self.background = False

    def session_ended(self, action: str) -> None:
        if self.desktop is not None:
            self.desktop.destroy()
            self.desktop = None
        if os.environ.get("SENTINELLE_LIVE") == "1" and action in ("poweroff", "reboot"):
            # Système live : on demande au PID 1 (sentinelle-init) d'éteindre ou de redémarrer VRAIMENT la machine.
            try:
                Path("/run/sentinelle-action").write_text(action)
            except OSError:
                pass
            self.root.destroy()
        elif action == "poweroff":
            self.root.destroy()
        elif action == "reboot":
            self.boot() if self.config.boot_animation else self.login()
        else:
            self.login_screen_after_logout()

    def login_screen_after_logout(self) -> None:
        if self.config.has_password:
            self.login()
            return

        def build() -> tk.Misc:
            screen = LoginScreen(self.root, self.config, self.open_desktop, user=default_user())
            screen.pack(fill="both", expand=True)
            return screen

        # Sans mot de passe, « fermer la session » ramène à l'écran de connexion (Entrée suffit).
        self._swap(build)

    def close_requested(self) -> None:
        if self.desktop is not None:
            if self.desktop.locked:  # Alt+F4 ne doit pas contourner le verrou
                return
            if self.desktop.can_hide():
                self.desktop.hide_window()  # la croix réduit dans la zone de notification
            else:
                self.desktop.end_session("poweroff")
        else:
            self.root.destroy()
