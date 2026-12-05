"""Confiance par signature numérique : un programme signé par un éditeur valide est plus probablement normal.

Un programme signé peut quand même être malveillant (certificat volé) : cette confiance
baisse un score, elle n'excuse jamais une signature SHA-256 locale ni un verdict AMSI.
"""

from __future__ import annotations

import os
import threading
from typing import Callable

from winsys import powershell

_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
foreach ($p in ($env:SENTINELLE_ARG0 -split "`n")) {
    if ($p) { $s = Get-AuthenticodeSignature -LiteralPath $p; "$($s.Status)|$p" }
}
"""


def _powershell_runner(paths: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for start in range(0, len(paths), 40):
        chunk = paths[start : start + 40]
        for line in powershell(_SCRIPT, "\n".join(chunk)).splitlines():
            status, _, path = line.partition("|")
            if path:
                result[path] = status.strip()
    return result


class SignatureTrust:
    """True = signature valide, False = vérifiée et non valide, None = impossible à savoir."""

    def __init__(self, runner: Callable[[list[str]], dict[str, str]] = _powershell_runner) -> None:
        self.runner = runner
        self._cache: dict[tuple[str, int, int], bool] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key(path: str) -> tuple[str, int, int] | None:
        try:
            info = os.stat(path)
        except OSError:
            return None
        return os.path.normcase(path), info.st_size, info.st_mtime_ns

    def signed(self, paths: list[str]) -> dict[str, bool | None]:
        answers: dict[str, bool | None] = {}
        missing: list[str] = []
        with self._lock:
            for path in paths:
                key = self._key(path)
                if key is None:
                    answers[path] = None
                elif key in self._cache:
                    answers[path] = self._cache[key]
                else:
                    missing.append(path)
        if missing:
            try:
                statuses = self.runner(missing)
            except (OSError, FileNotFoundError):
                statuses = {}
            with self._lock:
                for path in missing:
                    status = statuses.get(path, "")
                    if not status:  # panne ou fichier illisible : ni oui, ni non, rien en mémoire
                        answers[path] = None
                        continue
                    valid = status == "Valid"
                    answers[path] = valid
                    key = self._key(path)
                    if key is not None:
                        self._cache[key] = valid
        return answers

    def is_signed(self, path: str) -> bool | None:
        return self.signed([path])[path]
