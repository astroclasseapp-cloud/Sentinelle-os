"""Offline signature database import with independently supplied SHA-256 pin."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import urllib.request
from pathlib import Path

from scan_cache import default_data_directory
from scanner import load_signatures


def import_signature_database(
    source: str | os.PathLike[str],
    expected_sha256: str,
    destination: str | os.PathLike[str] | None = None,
) -> tuple[Path, int]:
    if re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256) is None:
        raise ValueError("Fournis une empreinte SHA-256 complète obtenue séparément.")
    source_path = Path(source).expanduser().resolve(strict=True)
    target_path = (
        Path(destination)
        if destination is not None
        else default_data_directory() / "signatures.json"
    )
    target_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    digest = hashlib.sha256()
    try:
        with source_path.open("rb") as input_file, tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target_path.parent,
            prefix=target_path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as output_file:
            temporary_path = Path(output_file.name)
            while True:
                chunk = input_file.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                output_file.write(chunk)
            output_file.flush()
            os.fsync(output_file.fileno())

        if digest.hexdigest().casefold() != expected_sha256.casefold():
            raise ValueError("L'empreinte ne correspond pas; la base n'a pas été installée.")
        signature_count = len(load_signatures(temporary_path))
        os.replace(temporary_path, target_path)
        return target_path, signature_count
    except BaseException:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise


BAZAAR_URL = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
MAX_DOWNLOAD = 50 * 1024 * 1024


def parse_bazaar_csv(text: str) -> set[str]:
    """Premier jeton de 64 caractères hexadécimaux de chaque ligne de données."""
    hashes: set[str] = set()
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        match = re.search(r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])", line)
        if match:
            hashes.add(match.group(0).lower())
    return hashes


def update_from_malwarebazaar(
    auth_key: str, current: str | os.PathLike[str] | None = None
) -> tuple[Path, int, int]:
    """Ajoute les empreintes récentes de MalwareBazaar à la base de l'utilisateur."""
    if re.fullmatch(r"[A-Za-z0-9_-]{16,128}", auth_key) is None:
        raise ValueError("Auth-Key abuse.ch invalide.")
    try:
        with urllib.request.urlopen(BAZAAR_URL.format(key=auth_key), timeout=60) as response:
            data = response.read(MAX_DOWNLOAD + 1)
    except OSError as error:
        raise OSError(f"Téléchargement impossible : {error}") from error
    if len(data) > MAX_DOWNLOAD:
        raise ValueError("Le fichier téléchargé est trop volumineux.")
    new = parse_bazaar_csv(data.decode("utf-8", errors="replace"))
    if not new:
        raise ValueError("Aucune empreinte reçue ; vérifie ton Auth-Key.")
    target = default_data_directory() / "signatures.json"
    known = set(load_signatures(current))
    if target.exists():
        known |= load_signatures(target)
    merged = known | new
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps({"sha256": sorted(merged)}), encoding="utf-8")
    os.replace(temporary, target)
    return target, len(merged - known), len(merged)
