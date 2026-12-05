"""Noyau logique de l'OS : registre d'applications, table des processus, journal.

Ce module n'utilise pas Tk : il se teste seul. Le bureau (desktop.py) s'abonne
aux évènements pour créer ou fermer les fenêtres.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

from . import VERSION


@dataclass(frozen=True)
class AppManifest:
    app_id: str
    name: str
    description: str
    icon: str = "▣"
    single: bool = False
    size: tuple[int, int] = (760, 480)
    maximize: bool = False
    keywords: tuple[str, ...] = ()
    factory: Callable[..., Any] | None = field(default=None, compare=False)


@dataclass
class Process:
    pid: int
    app_id: str
    name: str
    started: float
    workspace: int = 1
    state: str = "running"
    window: Any = None
    terminate: Callable[[], None] | None = None


def _subsequence(needle: str, haystack: str) -> bool:
    position = 0
    for char in haystack:
        if position < len(needle) and char == needle[position]:
            position += 1
    return position == len(needle)


class Kernel:
    LOG_LIMIT = 500

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self.boot_time = clock()
        self._manifests: dict[str, AppManifest] = {}
        self._processes: dict[int, Process] = {}
        self._next_pid = 100
        self._log: deque[tuple[float, str, str]] = deque(maxlen=self.LOG_LIMIT)
        self._listeners: list[Callable[[str, Process], None]] = []
        self.version = VERSION
        self.log("info", f"Sentinelle OS {VERSION} : noyau logique initialisé")

    # --- journal -----------------------------------------------------------
    def log(self, level: str, message: str) -> None:
        self._log.append((self._clock() - self.boot_time, level, message))

    def dmesg(self, limit: int | None = None) -> list[str]:
        entries = list(self._log)
        if limit is not None:
            entries = entries[-limit:]
        return [f"[{stamp:12.6f}] {level}: {message}" for stamp, level, message in entries]

    def uptime(self) -> float:
        return self._clock() - self.boot_time

    # --- registre ----------------------------------------------------------
    def register(self, manifest: AppManifest) -> None:
        if manifest.app_id in self._manifests:
            raise ValueError(f"application déjà enregistrée : {manifest.app_id}")
        self._manifests[manifest.app_id] = manifest
        self.log("info", f"application enregistrée : {manifest.app_id}")

    def manifests(self) -> list[AppManifest]:
        return sorted(self._manifests.values(), key=lambda item: item.name.lower())

    def manifest(self, app_id: str) -> AppManifest:
        try:
            return self._manifests[app_id]
        except KeyError:
            raise KeyError(f"application inconnue : {app_id}") from None

    def find(self, query: str) -> list[AppManifest]:
        """Classe les applications : préfixe, sous-chaîne, mots-clés, lettres dans l'ordre."""
        text = query.strip().lower()
        if not text:
            return self.manifests()
        ranked: list[tuple[int, str, AppManifest]] = []
        for item in self._manifests.values():
            name = item.name.lower()
            identifier = item.app_id.lower()
            if name.startswith(text) or identifier.startswith(text):
                rank = 0
            elif text in name or text in identifier:
                rank = 1
            elif any(text in word.lower() for word in item.keywords) or text in item.description.lower():
                rank = 2
            elif _subsequence(text, name):
                rank = 3
            else:
                continue
            ranked.append((rank, name, item))
        ranked.sort(key=lambda entry: (entry[0], entry[1]))
        return [entry[2] for entry in ranked]

    def resolve(self, query: str) -> AppManifest | None:
        """Application correspondant exactement à `query`, sinon la meilleure, sinon None."""
        text = query.strip().lower()
        for item in self._manifests.values():
            if text in (item.app_id.lower(), item.name.lower()):
                return item
        found = self.find(text)
        return found[0] if found and text else None

    # --- processus ---------------------------------------------------------
    def subscribe(self, listener: Callable[[str, Process], None]) -> None:
        self._listeners.append(listener)

    def _emit(self, event: str, process: Process) -> None:
        for listener in list(self._listeners):
            listener(event, process)

    def running(self, app_id: str | None = None) -> list[Process]:
        items = sorted(self._processes.values(), key=lambda item: item.pid)
        if app_id is None:
            return items
        return [item for item in items if item.app_id == app_id]

    def get(self, pid: int) -> Process | None:
        return self._processes.get(pid)

    def spawn(self, app_id: str, workspace: int = 1) -> tuple[Process, bool]:
        """Démarre une application. Renvoie (processus, créé ?)."""
        manifest = self.manifest(app_id)
        if manifest.single:
            existing = self.running(app_id)
            if existing:
                return existing[0], False
        process = Process(
            pid=self._next_pid,
            app_id=app_id,
            name=manifest.name,
            started=self._clock(),
            workspace=workspace,
        )
        self._next_pid += 1
        self._processes[process.pid] = process
        self.log("info", f"processus {process.pid} démarré : {manifest.name}")
        self._emit("spawn", process)
        return process, True

    def exit(self, pid: int) -> bool:
        """Retire un processus de la table (appelé quand sa fenêtre est fermée)."""
        process = self._processes.pop(pid, None)
        if process is None:
            return False
        process.state = "exited"
        self.log("info", f"processus {pid} terminé : {process.name}")
        self._emit("exit", process)
        return True

    def kill(self, pid: int) -> bool:
        """Termine un processus de l'OS sans demander de confirmation à l'appli."""
        process = self._processes.get(pid)
        if process is None:
            return False
        self.log("warn", f"processus {pid} tué : {process.name}")
        if process.terminate is not None:
            try:
                process.terminate()
            except Exception as error:  # la fenêtre peut déjà être détruite
                self.log("error", f"arrêt de {pid} : {error}")
        self.exit(pid)
        return True
