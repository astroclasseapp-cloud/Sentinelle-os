"""Intégrité : empreintes SHA-256 d'un dossier et détection des changements."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Callable

CHUNK = 1024 * 1024


def hash_file(path: str | os.PathLike[str]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def snapshot(folder: str | os.PathLike[str], limit: int = 20000,
             cancel: Callable[[], bool] | None = None) -> dict[str, dict]:
    root = Path(folder)
    result: dict[str, dict] = {}
    for current, directories, files in os.walk(root, followlinks=False):
        directories.sort()
        for name in sorted(files):
            if cancel is not None and cancel():
                return result
            if len(result) >= limit:
                return result
            path = Path(current) / name
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                info = path.stat()
                result[path.relative_to(root).as_posix()] = {
                    "sha256": hash_file(path), "size": info.st_size, "mtime": int(info.st_mtime)}
            except OSError:
                continue
    return result


def compare(before: dict[str, dict], after: dict[str, dict]) -> dict[str, list[str]]:
    changes = {"ajoutés": [], "supprimés": [], "modifiés": []}
    for name in sorted(after):
        if name not in before:
            changes["ajoutés"].append(name)
        elif before[name].get("sha256") != after[name].get("sha256"):
            changes["modifiés"].append(name)
    changes["supprimés"] = sorted(name for name in before if name not in after)
    return changes


def save(manifest: dict[str, dict], target: str | os.PathLike[str]) -> None:
    Path(target).write_text(json.dumps(manifest, indent=1, sort_keys=True), encoding="utf-8")


def load(source: str | os.PathLike[str]) -> dict[str, dict]:
    data = json.loads(Path(source).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("fichier de référence invalide")
    return {str(k): v for k, v in data.items() if isinstance(v, dict)}
