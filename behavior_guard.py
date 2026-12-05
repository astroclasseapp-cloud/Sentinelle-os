"""Metadata-only detector for unusual bursts of file changes."""

from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass
from typing import Iterable

from folder_monitor import FileChange


WINDOW_SECONDS = 90.0
MAX_RECORDED_EVENTS = 100_000
ALERT_SCORE = 70


@dataclass(frozen=True)
class MutationAssessment:
    score: int
    label: str
    created: int
    modified: int
    deleted: int
    reasons: tuple[str, ...]

    @property
    def should_alert(self) -> bool:
        return self.score >= ALERT_SCORE


class MutationBurstGuard:
    """Score only event counts; it never reads, changes, or blocks files."""

    def __init__(
        self,
        *,
        window_seconds: float = WINDOW_SECONDS,
        max_recorded_events: int = MAX_RECORDED_EVENTS,
    ) -> None:
        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, (int, float))
            or not math.isfinite(window_seconds)
            or window_seconds < 1
        ):
            raise ValueError("La fenêtre d'observation doit durer au moins une seconde.")
        if type(max_recorded_events) is not int or max_recorded_events < 100:
            raise ValueError("La limite d'événements doit être un entier d'au moins 100.")
        self.window_seconds = window_seconds
        self._events: deque[tuple[float, str]] = deque(
            maxlen=max_recorded_events
        )

    def observe(
        self,
        changes: Iterable[FileChange],
        *,
        now: float | None = None,
    ) -> MutationAssessment:
        timestamp = time.monotonic() if now is None else now
        if (
            isinstance(timestamp, bool)
            or not isinstance(timestamp, (int, float))
            or not math.isfinite(timestamp)
        ):
            raise ValueError("L'horodatage doit être une valeur finie.")

        for change in changes:
            if not isinstance(change, FileChange):
                raise TypeError("Chaque événement doit être un FileChange.")
            if change.kind not in ("created", "modified", "deleted"):
                raise ValueError(f"Type de changement inconnu : {change.kind}")
            self._events.append((timestamp, change.kind))

        cutoff = timestamp - self.window_seconds
        while self._events and self._events[0][0] < cutoff:
            self._events.popleft()

        counts = {"created": 0, "modified": 0, "deleted": 0}
        for _, event_kind in self._events:
            counts[event_kind] += 1
        score, reasons = self._score(counts)
        if score >= ALERT_SCORE:
            label = "Activité de fichiers suspecte"
        elif score >= 40:
            label = "Activité inhabituelle à vérifier"
        else:
            label = "Activité habituelle"
        return MutationAssessment(
            score=score,
            label=label,
            created=counts["created"],
            modified=counts["modified"],
            deleted=counts["deleted"],
            reasons=tuple(reasons),
        )

    @staticmethod
    def _score(counts: dict[str, int]) -> tuple[int, list[str]]:
        created = counts["created"]
        modified = counts["modified"]
        deleted = counts["deleted"]
        score = 0
        reasons: list[str] = []
        total_mutations = modified + deleted

        if modified >= 12:
            score += 40
            reasons.append(f"{modified} fichiers modifiés dans la fenêtre récente")
        if modified >= 24:
            score += 20
            reasons.append("volume élevé de modifications")
        if deleted >= 8:
            score += 30
            reasons.append(f"{deleted} fichiers supprimés dans la fenêtre récente")
        if created >= 16 and deleted >= 8:
            score += 15
            reasons.append("créations et suppressions nombreuses dans la même période")
        if total_mutations >= 25:
            score += 15
            reasons.append("fort volume cumulé de modifications et suppressions")
        return min(score, 100), reasons

    def clear(self) -> None:
        self._events.clear()
