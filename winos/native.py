"""Pont vers les programmes natifs (C / C++ / assembleur) de Sentinelle OS."""

from __future__ import annotations

import subprocess
from pathlib import Path

SUM = "/usr/lib/sentinelle/sentinelle-sum"


def file_hashes(path: str | Path, exe: str = SUM) -> dict[str, str] | None:
    """Empreintes CRC-32C et FNV-1a d'un fichier, calculées en assembleur ; None si l'outil ou le fichier manque."""
    try:
        out = subprocess.run([exe, str(path)], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    parts = out.stdout.split(None, 3)
    if out.returncode != 0 or len(parts) < 4:
        return None
    return {"crc32c": parts[0], "fnv1a": parts[1], "size": parts[2]}
