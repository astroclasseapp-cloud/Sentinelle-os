"""Bounded local event history without file contents."""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from scan_cache import default_data_directory


@dataclass(frozen=True)
class AuditEvent:
    event_id: int
    created_at: str
    category: str
    summary: str
    subject: str | None


class AuditLog:
    def __init__(
        self,
        database_path: str | os.PathLike[str] | None = None,
        max_events: int = 5000,
    ) -> None:
        if not 100 <= max_events <= 100_000:
            raise ValueError("La limite d'événements doit être comprise entre 100 et 100000.")
        if database_path is None:
            database_path = default_data_directory() / "events.sqlite3"
        self.database_path = Path(database_path)
        self.max_events = max_events
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.database_path, timeout=5)) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    category TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    subject TEXT
                )
                """
            )

    def record(
        self, category: str, summary: str, subject: str | None = None
    ) -> None:
        if not category or len(category) > 64:
            raise ValueError("La catégorie d'événement est invalide.")
        if not summary or len(summary) > 1000:
            raise ValueError("Le résumé d'événement doit contenir de 1 à 1000 caractères.")
        if subject is not None and len(subject) > 2048:
            raise ValueError("Le sujet de l'événement est trop long.")
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with closing(sqlite3.connect(self.database_path, timeout=5)) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO audit_events (created_at, category, summary, subject)
                    VALUES (?, ?, ?, ?)
                    """,
                    (timestamp, category, summary, subject),
                )
                connection.execute(
                    """
                    DELETE FROM audit_events
                    WHERE id NOT IN (
                        SELECT id FROM audit_events ORDER BY id DESC LIMIT ?
                    )
                    """,
                    (self.max_events,),
                )

    def recent(self, limit: int = 200) -> tuple[AuditEvent, ...]:
        if not 1 <= limit <= self.max_events:
            raise ValueError("La limite de lecture d'événements est invalide.")
        with closing(sqlite3.connect(self.database_path, timeout=5)) as connection:
            rows = connection.execute(
                """
                SELECT id, created_at, category, summary, subject
                FROM audit_events ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return tuple(AuditEvent(*row) for row in rows)
