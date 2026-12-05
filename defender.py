"""Lance une analyse Microsoft Defender comme second moteur."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


def find_mpcmdrun() -> Path:
    if os.name != "nt":
        raise OSError("Microsoft Defender nécessite Windows.")
    platform = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft/Windows Defender/Platform"
    candidates = sorted(
        platform.glob("*/MpCmdRun.exe"),
        key=lambda p: [int(n) for n in p.parent.name.replace("-", ".").split(".") if n.isdigit()],
        reverse=True,
    )
    candidates.append(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Defender/MpCmdRun.exe")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("MpCmdRun.exe (Microsoft Defender) est introuvable.")


def run_defender_scan(full: bool) -> tuple[int, str]:
    result = subprocess.run(
        [str(find_mpcmdrun()), "-Scan", "-ScanType", "2" if full else "1"],
        capture_output=True, text=True, errors="replace", check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return result.returncode, (result.stdout + result.stderr).strip()
