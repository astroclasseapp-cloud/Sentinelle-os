"""Small local SQLite history for completed Sentinelle scans."""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from scanner import ScanResult


@dataclass(frozen=True)
class HistoryEntry:
    scanned_at: str
    root: str
    files_scanned: int
    findings: int
    errors: int
    elapsed_seconds: float
    cancelled: bool


class ScanHistory:
    def __init__(self, database_path: str | os.PathLike[str] | None = None) -> None:
        if database_path is None:
            base = Path(
                os.environ.get("LOCALAPPDATA", Path.home() / ".local" / "share")
            )
            database_path = base / "Sentinelle" / "history.sqlite3"
        self.database_path = Path(database_path)

    def _connect(self) -> sqlite3.Connection:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.database_path, timeout=5)
        try:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY,
                    scanned_at TEXT NOT NULL,
                    root TEXT NOT NULL,
                    files_scanned INTEGER NOT NULL,
                    findings INTEGER NOT NULL,
                    errors INTEGER NOT NULL,
                    elapsed_seconds REAL NOT NULL,
                    cancelled INTEGER NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_exclusions (
                    path TEXT PRIMARY KEY,
                    added_at TEXT NOT NULL
                )
                """
            )
        except sqlite3.Error:
            connection.close()
            raise
        return connection

    def record(self, result: ScanResult) -> None:
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO scan_history
                        (scanned_at, root, files_scanned, findings, errors,
                         elapsed_seconds, cancelled)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        result.root,
                        result.scanned,
                        len(result.findings),
                        result.errors,
                        result.elapsed_seconds,
                        int(result.cancelled),
                    ),
                )

    def recent(self, limit: int = 100) -> tuple[HistoryEntry, ...]:
        if limit < 1:
            raise ValueError("La limite d'historique doit être positive.")
        with closing(self._connect()) as connection:
            with connection:
                rows = connection.execute(
                    """
                    SELECT scanned_at, root, files_scanned, findings, errors,
                           elapsed_seconds, cancelled
                    FROM scan_history
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return tuple(
            HistoryEntry(
                scanned_at=row[0],
                root=row[1],
                files_scanned=row[2],
                findings=row[3],
                errors=row[4],
                elapsed_seconds=row[5],
                cancelled=bool(row[6]),
            )
            for row in rows
        )

    @staticmethod
    def _normalize_exclusion(path: str | os.PathLike[str]) -> str:
        resolved = Path(path).expanduser().resolve(strict=True)
        if not resolved.is_dir() and not resolved.is_file():
            raise ValueError(
                f"Le chemin d'exclusion n'est pas un fichier ou dossier : {resolved}"
            )
        return os.path.normcase(str(resolved))

    def exclusions(self) -> tuple[str, ...]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT path FROM scan_exclusions ORDER BY path COLLATE NOCASE"
            ).fetchall()
        return tuple(row[0] for row in rows)

    def add_exclusion(self, path: str | os.PathLike[str]) -> None:
        normalized = self._normalize_exclusion(path)
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO scan_exclusions (path, added_at)
                    VALUES (?, ?)
                    """,
                    (normalized, timestamp),
                )

    def remove_exclusion(self, path: str | os.PathLike[str]) -> None:
        normalized = os.path.normcase(os.path.abspath(os.fspath(path)))
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    "DELETE FROM scan_exclusions WHERE path = ?", (normalized,)
                )
