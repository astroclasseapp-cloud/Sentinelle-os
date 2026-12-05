"""Fichiers leurres : s'ils changent, un programme touche à des fichiers qu'il ne devrait pas."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import secrets
import threading
from pathlib import Path
from typing import Iterable

from scan_cache import default_data_directory

PREFIX = "!000_sentinelle_leurre_"
EXTENSIONS = (".docx", ".xlsx", ".jpg", ".txt")
_LOCK = threading.RLock()  # la surveillance ne doit pas lire pendant un retrait


def _locked(method):
    @functools.wraps(method)
    def wrapper(*args, **kwargs):
        with _LOCK:
            return method(*args, **kwargs)

    return wrapper


class CanaryStore:
    def __init__(self, directory: Path | None = None) -> None:
        self.manifest = (directory or default_data_directory()) / "leurres.json"

    def load(self) -> dict[str, str]:
        try:
            return json.loads(self.manifest.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def _save(self, entries: dict[str, str]) -> None:
        self.manifest.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.manifest.with_suffix(".tmp")
        temporary.write_text(json.dumps(entries), encoding="utf-8")
        os.replace(temporary, self.manifest)

    @_locked
    def place(self, folders: Iterable[Path]) -> int:
        """Ajoute les leurres manquants ; n'écrase jamais un fichier existant."""
        entries = self.load()
        created = 0
        for folder in folders:
            if not folder.is_dir():
                continue
            for extension in EXTENSIONS:
                if any(Path(p).parent == folder and p.endswith(extension) for p in entries):
                    continue
                path = folder / f"{PREFIX}{secrets.token_hex(3)}{extension}"
                content = (b"Fichier leurre de Sentinelle. Ne pas modifier.\n"
                           + secrets.token_bytes(2048))
                try:
                    with path.open("xb") as file:
                        file.write(content)
                except OSError:
                    continue
                entries[str(path)] = hashlib.sha256(content).hexdigest()
                created += 1
        self._save(entries)
        return created

    @_locked
    def check(self) -> list[str]:
        alerts: list[str] = []
        for path, digest in self.load().items():
            try:
                current = hashlib.sha256(Path(path).read_bytes()).hexdigest()
            except FileNotFoundError:
                alerts.append(f"Leurre supprimé ou renommé : {path}")
                continue
            except OSError:
                continue
            if current != digest:
                alerts.append(f"Leurre modifié : {path}")
        return alerts

    @_locked
    def remove(self) -> int:
        """Retire les leurres intacts. Un leurre modifié est laissé comme preuve."""
        removed = 0
        for path, digest in self.load().items():
            file = Path(path)
            try:
                if file.name.startswith(PREFIX) and (
                    hashlib.sha256(file.read_bytes()).hexdigest() == digest
                ):
                    file.unlink()
                    removed += 1
            except OSError:
                continue
        self._save({})
        return removed
