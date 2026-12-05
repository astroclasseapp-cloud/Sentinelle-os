"""Surveillance en direct par vérifications répétées.

Elle réagit quelques secondes après l'apparition d'un fichier ou d'un processus.
Sans pilote système, elle ne peut pas empêcher une première exécution.
"""

from __future__ import annotations

import os
import string
import threading
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from scanner import EICAR_TEST_PATTERN, Finding, scan_paths
from winsys import known_folder

# Seules ces détections sont assez sûres pour agir sans demander.
CONFIRMED = {"Signature locale", "Verdict AMSI", "Test antivirus"}
MAX_WATCHED = 60_000
MAX_BATCH = 200
MAX_RETRIES = 15
_JUNCTION_TAG = 0xA0000003


@dataclass(frozen=True)
class Event:
    kind: str  # "info", "alerte", "erreur" ou "arret"
    message: str
    findings: tuple[Finding, ...] = ()
    source: object = None


def is_eicar_file(path: str) -> bool:
    """Le fichier EST le test EICAR (et ne fait pas que le citer)."""
    try:
        if os.path.getsize(path) > 128:
            return False
        with open(path, "rb") as file:
            return file.read(128).startswith(EICAR_TEST_PATTERN)
    except OSError:
        return False


def auto_eligible(finding: Finding) -> bool:
    """Détection assez sûre pour agir sans demander."""
    if finding.category not in CONFIRMED:
        return False
    return finding.category != "Test antivirus" or is_eicar_file(finding.path)


def _readable(path: str) -> bool | None:
    """True lisible, False à réessayer, None disparu."""
    if os.path.isdir(path):
        return True
    try:
        with open(path, "rb") as file:
            file.read(1)
    except FileNotFoundError:
        return None
    except OSError:
        return False
    return True


def default_watch_folders() -> tuple[Path, ...]:
    candidates = [known_folder(n) for n in ("Downloads", "Desktop", "Documents")]
    for variable, extra in (("TEMP", ""), ("APPDATA", ""), (
        "APPDATA", "Microsoft/Windows/Start Menu/Programs/Startup"
    )):
        value = os.environ.get(variable)
        if value:
            candidates.append(Path(value) / extra)
    return tuple(dict.fromkeys(p for p in candidates if p.is_dir()))


def removable_roots() -> set[str]:
    if os.name != "nt":
        return set()
    import ctypes

    return {
        f"{c}:\\" for c in string.ascii_uppercase
        if ctypes.windll.kernel32.GetDriveTypeW(f"{c}:\\") == 2 and os.path.isdir(f"{c}:\\")
    }


class RealtimeGuard:
    def __init__(
        self,
        folders: Iterable[Path],
        on_event: Callable[[Event], None],
        *,
        interval: float = 2.0,
        signature_file=None,
        rules_file=None,
        exclusions=(),
        processes: Callable[[], list] | None = None,
        drives: Callable[[], set[str]] = removable_roots,
        canaries=None,
    ) -> None:
        self.folders = tuple(Path(f) for f in folders)
        self.on_event = on_event
        self.interval = interval
        self.options = dict(signature_file=signature_file, rules_file=rules_file,
                            exclusions=tuple(exclusions))
        self.processes = processes
        self.drives = drives
        self.canaries = canaries
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._known: dict[str, tuple[int, int]] = {}
        self._waiting: dict[str, tuple[int, int]] = {}
        self._images: set[str] = set()
        self._drives: set[str] = set()
        self._canary_alerts: set[str] = set()
        self.truncated: tuple[str, ...] = ()
        self._attempts: dict[str, int] = {}

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="sentinelle-direct")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _snapshot(self) -> dict[str, tuple[int, int]]:
        result: dict[str, tuple[int, int]] = {}
        # Chaque dossier a sa part, pour que Temp ne masque pas les autres.
        share = MAX_WATCHED // max(1, len(self.folders))
        truncated = []
        for root in self.folders:
            pending = deque([str(root)])
            count = 0
            while pending and count < share and not self._stop.is_set():
                try:
                    with os.scandir(pending.popleft()) as entries:
                        for entry in entries:
                            try:
                                if entry.is_dir(follow_symlinks=False):
                                    tag = getattr(entry.stat(follow_symlinks=False),
                                                  "st_reparse_tag", 0)
                                    if tag != _JUNCTION_TAG:  # une jonction mène ailleurs
                                        pending.append(entry.path)
                                elif entry.is_file(follow_symlinks=False):
                                    info = entry.stat(follow_symlinks=False)
                                    result[entry.path] = (info.st_size, info.st_mtime_ns)
                                    count += 1
                            except OSError:
                                continue
                            if count >= share:
                                break
                except OSError:
                    continue
            if count >= share:
                truncated.append(str(root))
        self.truncated = tuple(truncated)
        return result

    def prime(self) -> None:
        """Mémorise l'existant : seuls les nouveautés seront analysées ensuite."""
        self._known = self._snapshot()
        self._drives = self.drives()
        if self.processes:
            self._images = {os.path.normcase(p.image) for p in self.processes() if p.image}

    def poll(self) -> None:
        current = self._snapshot()
        ready: list[str] = []
        waiting: dict[str, tuple[int, int]] = {}
        for path, state in current.items():
            if self._known.get(path) == state:
                continue
            # Un fichier doit rester stable entre deux passages (téléchargement fini).
            if self._waiting.get(path) == state and len(ready) < MAX_BATCH:
                ready.append(path)
                self._known[path] = state
            else:
                waiting[path] = state
        self._waiting = waiting
        for path in list(self._known):
            if path not in current:
                del self._known[path]

        images: dict[str, str] = {}
        if self.processes:
            try:
                for process in self.processes():
                    key = os.path.normcase(process.image)
                    if key and key not in self._images:
                        images[process.image] = key
            except OSError as error:
                self.on_event(Event("erreur", f"Processus non vérifiés : {error}"))
        batch = list(dict.fromkeys([*ready, *images]))
        if batch:
            retry = self._scan(batch, f"{len(batch)} nouveauté(s) analysée(s)")
            for path in batch:
                if path in retry:
                    self._attempts[path] = self._attempts.get(path, 0) + 1
                    if self._attempts[path] < MAX_RETRIES:
                        # Pas encore analysé : on le reprend au prochain passage.
                        if path in current:
                            self._known.pop(path, None)
                            self._waiting[path] = current[path]
                        continue
                    self.on_event(Event("erreur", f"Illisible, NON analysé : {path}"))
                self._attempts.pop(path, None)
                if path in images:
                    self._images.add(images[path])

        drives = self.drives()
        for drive in sorted(drives - self._drives):
            self.on_event(Event("info", f"Clé USB détectée : {drive} — analyse en cours."))
            self._scan([drive], f"Clé {drive} analysée")
        self._drives = drives

        if self.canaries:
            alerts = set(self.canaries.check())
            for message in sorted(alerts - self._canary_alerts):
                self.on_event(Event("alerte", "RANÇONGICIEL POSSIBLE — " + message))
            self._canary_alerts = alerts

    def _scan_batch(self, paths: list[str]):
        return scan_paths(
            [Path(p) for p in paths], workers=2, use_cache=False,
            cancel_event=self._stop, scan_amsi=os.name == "nt", **self.options,
        )

    def _scan(self, paths: list[str], label: str) -> set[str]:
        """Analyse ce qui est lisible ; renvoie les chemins à réessayer."""
        states = {path: _readable(path) for path in paths}
        ready = [path for path, state in states.items() if state]
        retry = {path for path, state in states.items() if state is False}
        if not ready:
            return retry
        results = []
        try:
            results.append(self._scan_batch(ready))
        except (OSError, ValueError):
            # Un fichier disparu ne doit pas annuler tout le lot.
            for path in ready:
                try:
                    results.append(self._scan_batch([path]))
                except FileNotFoundError:
                    continue
                except (OSError, ValueError) as error:
                    retry.add(path)
                    self.on_event(Event("erreur", f"Analyse impossible : {path} : {error}"))
        serious = tuple(
            f for result in results for f in result.findings if f.severity != "Information"
        )
        if serious:
            self.on_event(Event("alerte", f"{label} : {len(serious)} alerte(s).", serious))
        elif results:
            self.on_event(Event("info", f"{label} : rien à signaler."))
        return retry

    def _run(self) -> None:
        try:
            self.prime()
            self.on_event(Event("info", f"Protection en direct active "
                                        f"({len(self._known)} fichiers surveillés)."))
            if self.truncated:
                self.on_event(Event("erreur", "Dossiers trop grands, surveillés en partie : "
                                              + ", ".join(self.truncated)))
            while not self._stop.wait(self.interval):
                try:
                    self.poll()
                except Exception as error:  # un passage raté ne coupe pas la protection
                    self.on_event(Event("erreur", f"Passage incomplet : {error}"))
        except Exception as error:
            self.on_event(Event("erreur", f"Protection en direct interrompue : {error}"))
        finally:
            self.on_event(Event("arret", "Protection en direct arrêtée.", source=self))
