"""Validated per-user preferences for Sentinelle."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from scan_cache import default_data_directory


PROFILE_DEFAULTS = {
    "Rapide": {"scan_archives": False, "scan_amsi": True, "use_cache": True},
    "Équilibré": {"scan_archives": True, "scan_amsi": True, "use_cache": True},
    "Approfondi": {"scan_archives": True, "scan_amsi": True, "use_cache": False},
}
PREFERENCE_KEYS = {
    "profile",
    "scan_archives",
    "scan_amsi",
    "use_cache",
    "workers",
    "signature_file",
    "rules_file",
}


@dataclass(frozen=True)
class AppPreferences:
    profile: str = "Équilibré"
    scan_archives: bool = True
    scan_amsi: bool = os.name == "nt"
    use_cache: bool = True
    workers: int | None = None
    signature_file: str = ""
    rules_file: str = ""


class SettingsStore:
    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = (
            Path(path)
            if path is not None
            else default_data_directory() / "settings.json"
        )

    @staticmethod
    def _validate(value: object) -> AppPreferences:
        if not isinstance(value, dict) or set(value) != PREFERENCE_KEYS:
            raise ValueError("Le fichier de réglages Sentinelle a un format invalide.")
        if value["profile"] not in (*PROFILE_DEFAULTS, "Personnalisé"):
            raise ValueError("Le profil Sentinelle enregistré n'est pas reconnu.")
        for key in ("scan_archives", "scan_amsi", "use_cache"):
            if type(value[key]) is not bool:
                raise ValueError(f"Le réglage « {key} » doit être vrai ou faux.")
        workers = value["workers"]
        if workers is not None and (
            type(workers) is not int or not 1 <= workers <= 16
        ):
            raise ValueError("Le nombre de workers doit être compris entre 1 et 16.")
        for key in ("signature_file", "rules_file"):
            if not isinstance(value[key], str):
                raise ValueError(f"Le chemin « {key} » doit être du texte.")
        return AppPreferences(**value)

    def load(self) -> AppPreferences:
        if not self.path.exists():
            return AppPreferences()
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise ValueError(
                f"Impossible de lire les réglages Sentinelle : {error}"
            ) from error
        return self._validate(document)

    def save(self, preferences: AppPreferences) -> None:
        validated = self._validate(asdict(preferences))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=self.path.name + ".",
                suffix=".tmp",
                delete=False,
            ) as file:
                temporary_path = Path(file.name)
                json.dump(asdict(validated), file, ensure_ascii=False, indent=2)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary_path, self.path)
        except OSError:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)
            raise


def profile_preferences(
    name: str, *, is_windows: bool = os.name == "nt"
) -> AppPreferences:
    if name not in PROFILE_DEFAULTS:
        raise ValueError(f"Profil inconnu : {name}")
    values = PROFILE_DEFAULTS[name]
    return AppPreferences(
        profile=name,
        scan_archives=values["scan_archives"],
        scan_amsi=values["scan_amsi"] and is_windows,
        use_cache=values["use_cache"],
    )
