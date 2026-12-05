"""Install or remove Sentinelle's per-user Windows Explorer menu entries."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys


MENU_KEYS = (
    (r"Software\Classes\*\shell\Sentinelle.Analyze", "%1"),
    (r"Software\Classes\Directory\shell\Sentinelle.Analyze", "%1"),
    (r"Software\Classes\Directory\Background\shell\Sentinelle.Analyze", "%V"),
)


def _python_windowless() -> Path:
    executable = Path(sys.executable)
    candidate = executable.with_name("pythonw.exe")
    if candidate.is_file():
        return candidate
    return executable


def _install(application_executable: Path | None = None) -> None:
    import winreg

    if application_executable is None:
        app_path = Path(__file__).with_name("app.py").resolve()
        launcher = _python_windowless()
        application_command = f'"{launcher}" "{app_path}"'
    else:
        launcher = application_executable.expanduser().resolve(strict=True)
        if not launcher.is_file():
            raise FileNotFoundError(f"Exécutable introuvable : {launcher}")
        application_command = f'"{launcher}"'
    for key_path, target in MENU_KEYS:
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            key_path,
            0,
            winreg.KEY_SET_VALUE,
        ) as menu_key:
            winreg.SetValueEx(menu_key, "", 0, winreg.REG_SZ, "Analyser avec Sentinelle")
        command = f'{application_command} --scan "{target}"'
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            key_path + r"\command",
            0,
            winreg.KEY_SET_VALUE,
        ) as command_key:
            winreg.SetValueEx(command_key, "", 0, winreg.REG_SZ, command)


def _uninstall() -> None:
    import winreg

    for key_path, _target in MENU_KEYS:
        try:
            winreg.DeleteKey(
                winreg.HKEY_CURRENT_USER, key_path + r"\command"
            )
        except FileNotFoundError:
            pass
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_path)
        except FileNotFoundError:
            pass


def main() -> None:
    if os.name != "nt":
        raise SystemExit("Le menu contextuel est uniquement disponible sous Windows.")

    parser = argparse.ArgumentParser(
        description="Gérer les entrées Sentinelle du menu contextuel Windows."
    )
    parser.add_argument("action", choices=("install", "uninstall"))
    parser.add_argument(
        "--executable",
        type=Path,
        help="utiliser un Sentinelle.exe déjà construit au lieu du script Python",
    )
    arguments = parser.parse_args()
    action = arguments.action
    if action == "install":
        _install(arguments.executable)
        print("Menu contextuel Sentinelle installé pour cet utilisateur.")
    else:
        _uninstall()
        print("Menu contextuel Sentinelle supprimé pour cet utilisateur.")


if __name__ == "__main__":
    main()
