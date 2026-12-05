"""Réglages de l'OS (fichier JSON) et mot de passe de session facultatif.

Le mot de passe ne protège QUE l'écran de connexion de Sentinelle OS : il ne
remplace pas la session Windows. Il est stocké salé et haché (PBKDF2).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from scan_cache import default_data_directory

ITERATIONS = 200_000


def default_path() -> Path:
    return default_data_directory() / "os.json"


@dataclass
class OsConfig:
    username: str = ""
    autostart_sentinelle: bool = True
    boot_animation: bool = True
    fullscreen: bool = True
    tiling: bool = False
    tray_enabled: bool = True
    close_to_tray: bool = True
    start_with_windows: bool = False
    password_salt: str = ""
    password_hash: str = ""

    @property
    def has_password(self) -> bool:
        return bool(self.password_hash and self.password_salt)

    def set_password(self, password: str) -> None:
        if not password:
            self.password_salt = ""
            self.password_hash = ""
            return
        salt = os.urandom(16)
        self.password_salt = salt.hex()
        self.password_hash = _hash(password, salt)

    def check_password(self, password: str) -> bool:
        if not self.has_password:
            return True
        try:
            salt = bytes.fromhex(self.password_salt)
        except ValueError:
            return False
        return hmac.compare_digest(_hash(password, salt), self.password_hash)


def _hash(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS).hex()


def load(path: Path | None = None) -> OsConfig:
    target = path or default_path()
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return OsConfig()
    if not isinstance(data, dict):
        return OsConfig()
    defaults = OsConfig()
    values = {}
    for item in fields(OsConfig):
        value = data.get(item.name, getattr(defaults, item.name))
        if isinstance(value, type(getattr(defaults, item.name))):
            values[item.name] = value
    return OsConfig(**values)


def save(config: OsConfig, path: Path | None = None) -> None:
    target = path or default_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(asdict(config), handle, indent=2)
        os.replace(temporary, target)
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
