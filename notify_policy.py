"""Quand l'IA doit-elle prévenir l'utilisateur ? (logique pure, testable)

L'autopilote décide seul ; on ne notifie que ce qui compte, sans spam :
- une action réelle de l'IA (programme gelé, bloqué, neutralisé…) ;
- une alerte qu'elle ne tranche pas seule (« à examiner », rançongiciel ?) ;
- une erreur de la protection.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from typing import Callable

MAX_PER_MINUTE = 6
DUPLICATE_SECONDS = 600
NOISY_ACTIONS = {"patrouille", "autopilote", "mode"}


@dataclass(frozen=True)
class Notice:
    level: str  # "info" | "warning" | "error"
    title: str
    message: str


class NotificationPolicy:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._sent: deque[float] = deque()
        self._seen: dict[tuple[str, str], float] = {}
        self.muted = False

    def consider(self, entry) -> Notice | None:
        if self.muted:
            return None
        kind = getattr(entry, "kind", "")
        action = getattr(entry, "action", "")
        target = getattr(entry, "target", "")
        detail = getattr(entry, "detail", "")
        if kind in ("debug", "refus") or action in NOISY_ACTIONS:
            return None
        if kind == "action":
            notice = Notice("warning", f"Sentinelle a agi : {action}", _short(target, detail))
        elif kind == "erreur":
            notice = Notice("error", "Sentinelle : erreur de protection", _short(action, detail))
        elif kind == "info" and action in ("à examiner", "rançongiciel ?"):
            notice = Notice("warning", f"Sentinelle : {action}", _short(target, detail))
        else:
            return None
        now = self.clock()
        key = (notice.title, target)
        if now - self._seen.get(key, -1e9) < DUPLICATE_SECONDS:
            return None
        while self._sent and now - self._sent[0] > 60:
            self._sent.popleft()
        if len(self._sent) >= MAX_PER_MINUTE:
            return None
        self._sent.append(now)
        self._seen[key] = now
        if len(self._seen) > 500:
            self._seen = {k: v for k, v in self._seen.items() if now - v < DUPLICATE_SECONDS}
        return notice


def _short(first: str, second: str) -> str:
    text = " — ".join(part for part in (first, second) if part and part != "-")
    return text[:240]
