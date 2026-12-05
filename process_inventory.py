"""Read-only inventory of running processes and common startup locations."""

from __future__ import annotations

import csv
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class InventoryItem:
    kind: str
    name: str
    location: str
    details: str


@dataclass(frozen=True)
class InventoryResult:
    items: tuple[InventoryItem, ...]
    errors: tuple[str, ...]


def _processes() -> tuple[InventoryItem, ...]:
    if os.name != "nt":
        raise OSError("L'inventaire des processus Windows n'est pas disponible.")
    tasklist = shutil.which("tasklist.exe")
    if tasklist is None:
        raise FileNotFoundError("tasklist.exe n'a pas été trouvé.")
    result = subprocess.run(
        [tasklist, "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode:
        raise OSError(result.stderr.strip() or "tasklist.exe n'a pas pu lire les processus.")
    items: list[InventoryItem] = []
    for row in csv.reader(result.stdout.splitlines()):
        if len(row) >= 5:
            items.append(
                InventoryItem(
                    "Processus",
                    row[0],
                    row[1],
                    f"PID {row[1]} · {row[4]}",
                )
            )
    return tuple(items)


def _startup_entries() -> tuple[tuple[InventoryItem, ...], tuple[str, ...]]:
    if os.name != "nt":
        raise OSError("L'inventaire du démarrage Windows n'est pas disponible.")
    import winreg

    items: list[InventoryItem] = []
    errors: list[str] = []
    registry_locations = (
        ("Utilisateur", winreg.HKEY_CURRENT_USER),
        ("Ordinateur", winreg.HKEY_LOCAL_MACHINE),
    )
    run_path = r"Software\Microsoft\Windows\CurrentVersion"
    views = (0, getattr(winreg, "KEY_WOW64_32KEY", 0x0200))
    for scope, hive in registry_locations:
        for view in views:
            for key_name in ("Run", "RunOnce"):
                try:
                    with winreg.OpenKey(
                        hive, run_path + "\\" + key_name, 0,
                        winreg.KEY_READ | view,
                    ) as key:
                        index = 0
                        while True:
                            try:
                                name, command, _kind = winreg.EnumValue(key, index)
                            except OSError as error:
                                if getattr(error, "winerror", None) == 259:
                                    break
                                raise
                            items.append(
                                InventoryItem(
                                    "Démarrage registre",
                                    name,
                                    f"{scope}\\{key_name}",
                                    str(command),
                                )
                            )
                            index += 1
                except FileNotFoundError:
                    continue
                except OSError as error:
                    errors.append(f"{scope} {key_name}: {error}")

    startup_directories = (
        ("Utilisateur", Path(os.environ.get("APPDATA", "")) /
         "Microsoft/Windows/Start Menu/Programs/Startup"),
        ("Commun", Path(os.environ.get("ProgramData", "")) /
         "Microsoft/Windows/Start Menu/Programs/StartUp"),
    )
    for scope, directory in startup_directories:
        if not directory.is_dir():
            continue
        try:
            for item in directory.iterdir():
                items.append(
                    InventoryItem("Dossier de démarrage", item.name, scope, str(item))
                )
        except OSError as error:
            errors.append(f"{scope} Startup: {error}")
    return tuple(items), tuple(errors)


def collect_inventory() -> InventoryResult:
    errors: list[str] = []
    try:
        processes = _processes()
    except (OSError, subprocess.SubprocessError) as error:
        processes = ()
        errors.append(f"Processus : {error}")
    try:
        startup, startup_errors = _startup_entries()
        errors.extend(startup_errors)
    except OSError as error:
        startup = ()
        errors.append(f"Démarrage : {error}")
    return InventoryResult(processes + startup, tuple(errors))
