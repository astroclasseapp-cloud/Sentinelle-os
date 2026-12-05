"""Persistent metadata cache for previously inspected files."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Sequence


def default_data_directory() -> Path:
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return root / "Sentinelle"


WRITE_BATCH_SIZE = 500


class ScanCache:
    """Cache partagé entre threads ; les écritures sont groupées par lots."""

    def __init__(self, database_path: str | os.PathLike[str] | None = None) -> None:
        if database_path is None:
            database_path = default_data_directory() / "cache.sqlite3"
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._shared: sqlite3.Connection | None = None
        self._pending: dict[str, tuple] = {}
        self._failure_lock = threading.Lock()
        self._failure: str | None = None

        with closing(sqlite3.connect(self.database_path, timeout=10)) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS file_cache (
                    path TEXT PRIMARY KEY,
                    size INTEGER NOT NULL,
                    mtime_ns INTEGER NOT NULL,
                    file_id INTEGER NOT NULL,
                    profile TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    archive_members INTEGER NOT NULL
                )
                """
            )

    def _connection(self) -> sqlite3.Connection:
        if self._shared is None:
            self._shared = sqlite3.connect(
                self.database_path, timeout=10, check_same_thread=False
            )
            # Sûr en mode WAL, et évite une synchronisation disque par écriture.
            self._shared.execute("PRAGMA synchronous=NORMAL")
        return self._shared

    def flush(self) -> None:
        """Écrit les résultats en attente dans une seule transaction."""
        with self._lock:
            if not self._pending or self.failure is not None:
                return
            rows = list(self._pending.values())
            self._pending.clear()
            try:
                with self._connection() as connection:
                    connection.executemany(
                        """
                        INSERT OR REPLACE INTO file_cache
                            (path, size, mtime_ns, file_id, profile, findings_json,
                             archive_members)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        rows,
                    )
            except (sqlite3.Error, OverflowError) as error:
                self._disable(error)

    def close(self) -> None:
        with self._lock:
            self.flush()
            if self._shared is not None:
                self._shared.close()
                self._shared = None

    @property
    def failure(self) -> str | None:
        with self._failure_lock:
            return self._failure

    def _disable(self, error: sqlite3.Error) -> None:
        with self._failure_lock:
            if self._failure is None:
                self._failure = str(error)

    @staticmethod
    def _cache_key(path: str | os.PathLike[str]) -> str:
        return os.path.normcase(os.path.abspath(os.fspath(path)))

    def get(
        self,
        path: str | os.PathLike[str],
        size: int,
        mtime_ns: int,
        file_id: int,
        profile: str,
    ) -> tuple[tuple[dict[str, str], ...], int] | None:
        if self.failure is not None:
            return None
        key = self._cache_key(path)
        try:
            with self._lock:
                if key in self._pending:
                    row = self._pending[key][1:]
                else:
                    row = self._connection().execute(
                        """
                        SELECT size, mtime_ns, file_id, profile, findings_json,
                               archive_members
                        FROM file_cache
                        WHERE path = ?
                        """,
                        (key,),
                    ).fetchone()
        except sqlite3.Error as error:
            self._disable(error)
            return None
        if row is None or tuple(row[:4]) != (size, mtime_ns, file_id, profile):
            return None

        try:
            findings = json.loads(row[4])
        except json.JSONDecodeError:
            findings = None
        allowed_fields = {
            "path",
            "category",
            "severity",
            "reason",
            "sha256",
            "layer",
            "score",
        }
        required_fields = allowed_fields - {"layer", "score"}
        valid_findings = isinstance(findings, list) and all(
            isinstance(item, dict)
            and required_fields.issubset(item)
            and set(item).issubset(allowed_fields)
            and all(isinstance(item.get(key), str) for key in required_fields)
            and ("layer" not in item or isinstance(item["layer"], str))
            and (
                "score" not in item
                or (
                    type(item["score"]) is int
                    and 0 <= item["score"] <= 100
                )
            )
            for item in findings
        )
        if not valid_findings or type(row[5]) is not int or row[5] < 0:
            try:
                with self._lock:
                    self._pending.pop(key, None)
                    with self._connection() as connection:
                        connection.execute(
                            "DELETE FROM file_cache WHERE path = ?", (key,)
                        )
            except sqlite3.Error as error:
                self._disable(error)
            return None
        return tuple(findings), row[5]

    def put(
        self,
        path: str | os.PathLike[str],
        size: int,
        mtime_ns: int,
        file_id: int,
        profile: str,
        findings: Sequence[dict[str, str]],
        archive_members: int,
    ) -> None:
        if self.failure is not None:
            return
        key = self._cache_key(path)
        row = (
            key,
            size,
            mtime_ns,
            file_id,
            profile,
            json.dumps(findings, ensure_ascii=False, separators=(",", ":")),
            archive_members,
        )
        with self._lock:
            self._pending[key] = row
            if len(self._pending) >= WRITE_BATCH_SIZE:
                self.flush()
