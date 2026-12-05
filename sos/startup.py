"""Démarrage automatique : clé « Run » de l'utilisateur (Windows) ou fichier XDG autostart (Linux)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

VALUE_NAME = "SentinelleOS"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def desktop_file() -> Path:
    config = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return config / "autostart" / "sentinelle-os.desktop"


def _linux_command(background: bool) -> str:
    flag = " --background" if background else ""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"{flag}'
    return f'"{sys.executable}" "{Path(sys.argv[0]).resolve()}"{flag}'


def launch_command(background: bool = True) -> str:
    """Commande qui relance l'OS (exe PyInstaller, ou python + script)."""
    if sys.platform != "win32":
        return _linux_command(background)
    flag = " --background" if background else ""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"{flag}'
    script = Path(sys.argv[0]).resolve()
    interpreter = Path(sys.executable)
    windowless = interpreter.with_name("pythonw.exe")
    if windowless.exists():
        interpreter = windowless
    return f'"{interpreter}" "{script}"{flag}'


def is_registered() -> bool:
    if sys.platform != "win32":
        return desktop_file().exists()
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ) as key:
            winreg.QueryValueEx(key, VALUE_NAME)
            return True
    except OSError:
        return False


def register(command: str | None = None) -> bool:
    if sys.platform != "win32":
        try:
            target = desktop_file()
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("[Desktop Entry]\nType=Application\nName=Sentinelle OS\n"
                              f"Exec={command or launch_command()}\nX-GNOME-Autostart-enabled=true\n", encoding="utf-8")
            return True
        except OSError:
            return False
    import winreg

    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, VALUE_NAME, 0, winreg.REG_SZ, command or launch_command())
        return True
    except OSError:
        return False


def unregister() -> bool:
    if sys.platform != "win32":
        try:
            desktop_file().unlink()
        except FileNotFoundError:
            pass
        except OSError:
            return False
        return True
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, VALUE_NAME)
        return True
    except FileNotFoundError:
        return True
    except OSError:
        return False
