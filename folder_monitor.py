"""Opt-in bounded polling monitor for user-selected folders."""

from __future__ import annotations

import os
import stat
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Literal

from scanner import ScanResult, scan_paths


MAX_MONITORED_FILES = 20_000
FileState = tuple[int, int, int]
ChangeKind = Literal["created", "modified", "deleted"]


@dataclass(frozen=True)
class FileChange:
    path: str
    kind: ChangeKind
    previous: FileState | None
    current: FileState | None


class FolderMonitor:
    def __init__(
        self,
        root: str | os.PathLike[str],
        on_result: Callable[[ScanResult], None],
        on_status: Callable[[str], None],
        *,
        interval_seconds: int = 30,
        max_files: int = MAX_MONITORED_FILES,
        scan_archives: bool = True,
        scan_amsi: bool = False,
        signature_file: str | os.PathLike[str] | None = None,
        exclusions: Iterable[str | os.PathLike[str]] = (),
        scan_existing: bool = True,
        on_changes: Callable[[tuple[FileChange, ...]], None] | None = None,
        rules_file: str | os.PathLike[str] | None = None,
    ) -> None:
        if os.name != "nt":
            raise OSError("La surveillance de dossiers est prévue pour Windows.")
        if not 5 <= interval_seconds <= 3600:
            raise ValueError("L'intervalle de surveillance doit être entre 5 et 3600 s.")
        if not 1 <= max_files <= MAX_MONITORED_FILES:
            raise ValueError(f"Le plafond est de {MAX_MONITORED_FILES} fichiers surveillés.")
        if type(scan_existing) is not bool:
            raise ValueError("scan_existing doit être vrai ou faux.")
        self.root = Path(root).expanduser().resolve(strict=True)
        if not self.root.is_dir():
            raise NotADirectoryError(str(self.root))
        self.on_result = on_result
        self.on_status = on_status
        self.interval_seconds = interval_seconds
        self.max_files = max_files
        self.scan_archives = scan_archives
        self.scan_amsi = scan_amsi
        self.signature_file = signature_file
        self.rules_file = rules_file
        self.scan_existing = scan_existing
        self.on_changes = on_changes
        self.exclusions = tuple(
            os.path.normcase(
                os.path.abspath(str(Path(path).expanduser().resolve(strict=False)))
            )
            for path in exclusions
        )
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            raise RuntimeError("Cette surveillance est déjà active.")
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run,
            daemon=True,
            name="sentinelle-folder-monitor",
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _snapshot(self) -> dict[str, FileState]:
        snapshot: dict[str, FileState] = {}
        pending = [self.root]
        while pending:
            if self._stop.is_set():
                return snapshot
            directory = pending.pop()
            if self._is_excluded(directory):
                continue
            with os.scandir(directory) as entries:
                for entry in entries:
                    if self._stop.is_set():
                        return snapshot
                    if self._is_excluded(entry.path):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        metadata = entry.stat(follow_symlinks=False)
                        if not stat.S_ISREG(metadata.st_mode):
                            continue
                        key = os.path.normcase(os.path.abspath(entry.path))
                        snapshot[key] = (
                            metadata.st_size,
                            getattr(
                                metadata,
                                "st_mtime_ns",
                                int(metadata.st_mtime * 1_000_000_000),
                            ),
                            getattr(metadata, "st_ino", 0),
                        )
                        if len(snapshot) > self.max_files:
                            raise ValueError(
                                f"Le dossier dépasse la limite de {self.max_files} fichiers; "
                                "la surveillance a été arrêtée pour éviter une charge excessive."
                            )
        return snapshot

    @staticmethod
    def _diff(
        previous: dict[str, FileState], current: dict[str, FileState]
    ) -> tuple[FileChange, ...]:
        changes: list[FileChange] = []
        for path, state in current.items():
            old_state = previous.get(path)
            if old_state is None:
                changes.append(FileChange(path, "created", None, state))
            elif old_state != state:
                changes.append(FileChange(path, "modified", old_state, state))
        for path, old_state in previous.items():
            if path not in current:
                changes.append(FileChange(path, "deleted", old_state, None))
        return tuple(changes)

    def _is_excluded(self, path: str | os.PathLike[str]) -> bool:
        candidate = os.path.normcase(os.path.abspath(str(path)))
        for excluded in self.exclusions:
            try:
                if os.path.commonpath((candidate, excluded)) == excluded:
                    return True
            except ValueError:
                continue
        return False

    def _run(self) -> None:
        try:
            previous = self._snapshot()
            if self._stop.is_set():
                return
            self.on_status(
                f"Surveillance périodique active : {self.root} "
                f"({len(previous)} fichiers indexés)"
            )
            if self.scan_existing and previous and not self._stop.is_set():
                self.on_status(f"Analyse initiale du dossier : {self.root}")
                result = scan_paths(
                    [self.root],
                    workers=2,
                    scan_archives=self.scan_archives,
                    scan_amsi=self.scan_amsi,
                    use_cache=True,
                    signature_file=self.signature_file,
                    rules_file=self.rules_file,
                    exclusions=self.exclusions,
                    cancel_event=self._stop,
                )
                if not self._stop.is_set():
                    self.on_result(result)
            while not self._stop.wait(self.interval_seconds):
                current = self._snapshot()
                if self._stop.is_set():
                    return
                changes = self._diff(previous, current)
                previous = current
                if not changes:
                    continue
                if self.on_changes is not None:
                    self.on_changes(changes)
                changed_keys = [
                    change.path for change in changes if change.kind != "deleted"
                ]
                if not changed_keys:
                    continue
                result = scan_paths(
                    [Path(key) for key in changed_keys],
                    workers=2,
                    scan_archives=self.scan_archives,
                    scan_amsi=self.scan_amsi,
                    use_cache=True,
                    signature_file=self.signature_file,
                    rules_file=self.rules_file,
                    exclusions=self.exclusions,
                    cancel_event=self._stop,
                )
                if not self._stop.is_set():
                    self.on_result(result)
        except (OSError, ValueError, RuntimeError) as error:
            self.on_status(f"Surveillance arrêtée : {error}")
        finally:
            self.on_status("Surveillance périodique arrêtée.")
