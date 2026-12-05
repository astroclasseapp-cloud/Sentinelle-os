"""Per-user daily scan scheduling through Windows Task Scheduler."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


TASK_NAME = r"\Sentinelle\DailyScan"
_TIME = re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d\Z")


def _schtasks_path() -> str:
    executable = shutil.which("schtasks.exe")
    if executable is None:
        root = os.environ.get("SystemRoot", r"C:\Windows")
        candidate = Path(root) / "System32" / "schtasks.exe"
        if not candidate.is_file():
            raise FileNotFoundError("schtasks.exe n'a pas été trouvé.")
        executable = str(candidate)
    return executable


def _application_command(target: Path) -> str:
    if getattr(sys, "frozen", False):
        command = [sys.executable, "--scheduled-scan", str(target)]
    else:
        app_path = Path(__file__).with_name("app.py").resolve()
        command = [sys.executable, str(app_path), "--scheduled-scan", str(target)]
    return subprocess.list2cmdline(command)


def _run_schtasks(arguments: list[str]) -> str:
    result = subprocess.run(
        [_schtasks_path(), *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    output = "\n".join(part.strip() for part in (result.stdout, result.stderr) if part.strip())
    if result.returncode:
        raise OSError(output or f"schtasks.exe a échoué ({result.returncode}).")
    return output


def create_daily_scan(target: str | os.PathLike[str], start_time: str) -> str:
    if os.name != "nt":
        raise OSError("La planification Windows est uniquement disponible sous Windows.")
    if _TIME.fullmatch(start_time) is None:
        raise ValueError("L'heure doit respecter le format 24 h HH:MM.")
    directory = Path(target).expanduser().resolve(strict=True)
    if not directory.is_dir():
        raise NotADirectoryError(str(directory))
    task_command = _application_command(directory)
    if len(task_command) > 250:
        raise ValueError("La commande planifiée dépasse la limite sûre de longueur.")
    return _run_schtasks(
        [
            "/Create",
            "/SC",
            "DAILY",
            "/ST",
            start_time,
            "/TN",
            TASK_NAME,
            "/TR",
            task_command,
            "/F",
        ]
    )


def remove_daily_scan() -> str:
    if os.name != "nt":
        raise OSError("La planification Windows est uniquement disponible sous Windows.")
    return _run_schtasks(["/Delete", "/TN", TASK_NAME, "/F"])
