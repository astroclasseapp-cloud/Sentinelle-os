"""Cibles d'analyse automatiques : tout le PC, programmes actifs et démarrage."""

from __future__ import annotations

import json
import os
import re
import shutil
import string
import subprocess
from pathlib import Path

from process_inventory import _startup_entries

_FILE_IN_COMMAND = re.compile(
    r'[a-z]:\\[^"<>|*?\r\n]*?\.(?:exe|dll|sys|scr|com|ps1|vbs|js|bat|cmd|hta|lnk)(?=$|["\s,])',
    re.IGNORECASE,
)
_POWERSHELL = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$items = @()
$items += Get-CimInstance Win32_Process | ForEach-Object { $_.ExecutablePath; $_.CommandLine }
$items += Get-CimInstance Win32_Service | ForEach-Object { $_.PathName }
$items += Get-ScheduledTask | ForEach-Object { $_.Actions } | ForEach-Object { "$($_.Execute) $($_.Arguments)"; "$($_.Execute)" }
ConvertTo-Json -Compress -InputObject @($items | Where-Object { $_ })
"""


def full_scan_targets() -> tuple[Path, ...]:
    """Tous les disques fixes et amovibles (pas les lecteurs réseau ni les CD)."""
    if os.name != "nt":
        return (Path("/"),)
    import ctypes

    drives: list[Path] = []
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\"
        # 2 = amovible, 3 = fixe
        if ctypes.windll.kernel32.GetDriveTypeW(root) in (2, 3) and os.path.isdir(root):
            drives.append(Path(root))
    return tuple(drives)


def paths_in_commands(commands: list[str]) -> tuple[Path, ...]:
    found: dict[str, Path] = {}
    for command in commands:
        expanded = os.path.expandvars(command)
        for match in _FILE_IN_COMMAND.finditer(expanded):
            path = Path(match.group(0))
            try:
                if path.is_file():
                    found.setdefault(os.path.normcase(str(path)), path)
            except OSError:
                continue
    return tuple(found.values())


def active_targets() -> tuple[Path, ...]:
    """Fichiers des processus, services, tâches planifiées et entrées de démarrage."""
    if os.name != "nt":
        raise OSError("Cette analyse nécessite Windows.")
    powershell = shutil.which("powershell.exe")
    if powershell is None:
        raise FileNotFoundError("PowerShell n'a pas été trouvé.")
    result = subprocess.run(
        [powershell, "-NoProfile", "-NonInteractive", "-Command", _POWERSHELL],
        capture_output=True, encoding="utf-8", errors="replace", timeout=120,
        check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        value = json.loads(result.stdout.strip() or "[]")
    except json.JSONDecodeError as error:
        raise OSError("PowerShell a retourné une liste invalide.") from error
    commands = [item for item in value if isinstance(item, str)]
    entries, _errors = _startup_entries()
    commands.extend(entry.details for entry in entries)
    return paths_in_commands(commands)
