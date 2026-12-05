"""Autopilote : surveille, décide et agit seul, puis rapporte tout dans un journal.

Il relie la protection en direct, l'IA Cerbère et une patrouille périodique, applique
les règles de policy.py, et s'arrête de lui-même s'il agit trop (signe de fausses alertes).
"""

from __future__ import annotations

import itertools
import json
import os
import queue
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable

import analysis_tools as analysis
import policy
from ai_engine import AIEvent, AIMonitor, Baseline, executable_of, safe_to_freeze
from scan_cache import default_data_directory
from trust import SignatureTrust

MAX_JOURNAL = 1000


@dataclass(frozen=True)
class Entry:
    time: str
    kind: str  # "action", "info", "refus", "erreur", "debug"
    action: str
    target: str
    detail: str


def load_mode(directory: Path | None = None) -> str:
    try:
        value = json.loads(((directory or default_data_directory()) / "autopilote.json")
                           .read_text(encoding="utf-8")).get("mode")
    except (OSError, ValueError, AttributeError):
        return "équilibré"
    return value if value in policy.MODES else "équilibré"


def save_mode(mode: str, directory: Path | None = None) -> None:
    from remediation import _write_json

    folder = directory or default_data_directory()
    _write_json(folder / "autopilote.json", {"mode": mode})


class SystemExecutor:
    """Actions réelles sur Windows. Tout ce qui est réversible est mémorisé pour l'annulation."""

    def __init__(self, backend=None, backups=None) -> None:
        from remediation import PersistenceBackups
        from linuxsys import default_backend

        self.backend = backend or default_backend()
        self.backups = backups or PersistenceBackups()
        self.frozen: list = []
        self.blocked_file = default_data_directory() / "reseau_bloque.json"

    def freeze(self, process) -> str:
        if not safe_to_freeze(process):
            raise OSError("processus protégé")
        if any(p.pid == process.pid and p.created == process.created for p in self.frozen):
            return f"{process.name} (PID {process.pid}) déjà figé"
        self.backend.suspend(process)
        self.frozen.append(process)
        return f"{process.name} (PID {process.pid}) figé"

    def prune(self) -> int:
        """Oublie les processus figés qui n'existent plus ; renvoie ceux qui restent."""
        try:
            alive = {(p.pid, p.created) for p in self.backend.processes()}
        except OSError:
            return len(self.frozen)
        self.frozen = [p for p in self.frozen if (p.pid, p.created) in alive]
        return len(self.frozen)

    def block_network(self, path: str) -> str:
        from remediation import protection_reason

        if protection_reason(path):
            raise OSError("programme protégé")
        analysis.block_program(path)
        self._remember_block(path, True)
        return "réseau coupé pour ce programme"

    def _blocked(self) -> list[str]:
        from remediation import _read_list

        try:
            return [str(p) for p in _read_list(self.blocked_file)]
        except (OSError, ValueError):
            return []

    def _remember_block(self, path: str, add: bool) -> None:
        from remediation import _write_json

        paths = [p for p in self._blocked() if os.path.normcase(p) != os.path.normcase(path)]
        _write_json(self.blocked_file, [*paths, path] if add else paths)

    def neutralize(self, path: str, sha: str) -> str:
        from remediation import Neutralizer

        report = Neutralizer(self.backend).neutralize(path, sha or None, unattended=True)
        if not (report.removed or report.pending_reboot):
            raise OSError(report.verdict + " — " + " | ".join(report.steps[-2:]))
        return report.verdict

    def disable_startup(self, entry) -> str:
        self.backups.disable(self.backend, entry)
        return "démarrage désactivé (rétablissable dans l'onglet démarrage)"

    def enable_defender(self) -> str:
        return analysis.enable_defender_realtime()

    def panic(self) -> str:
        from remediation import installed_location

        count = 0
        for process in self.backend.processes():
            if (process.pid not in (os.getpid(), os.getppid())
                    and analysis.location_risks(process.image, process.name)
                    and not installed_location(process.image)
                    and safe_to_freeze(process)):
                try:
                    self.freeze(process)
                    count += 1
                except OSError:
                    continue
        return f"{count} programme(s) de zones à risque figé(s)"

    def release(self, path: str) -> int:
        """Reprend les processus figés de ce programme (faux positif déclaré)."""
        count = 0
        if os.path.normcase(path) in {os.path.normcase(p) for p in self._blocked()}:
            try:
                analysis.unblock_program(path)
                self._remember_block(path, False)
            except OSError:
                pass
        for process in list(self.frozen):
            if os.path.normcase(process.image) == os.path.normcase(path):
                try:
                    self.backend.resume(process)
                except OSError:
                    continue
                self.frozen.remove(process)
                count += 1
        return count

    def resume_all(self) -> tuple[int, int]:
        resumed = failed = 0
        for process in list(self.frozen):
            try:
                self.backend.resume(process)
                self.frozen.remove(process)
                resumed += 1
            except OSError:
                failed += 1
        return resumed, failed

    def undo_all(self) -> str:
        resumed, failed = self.resume_all()
        text = f"{resumed} processus repris, {failed} échec(s)"
        unblocked = 0
        for path in self._blocked():  # mémorisés sur disque : valable après un redémarrage
            try:
                analysis.unblock_program(path)
                self._remember_block(path, False)
                unblocked += 1
            except OSError:
                pass
        return text + f", {unblocked} blocage(s) réseau retiré(s)"


class Autopilot:
    def __init__(
        self, executor, on_report: Callable[[Entry], None], *, mode: str = "équilibré",
        trust: SignatureTrust | None = None, baseline: Baseline | None = None,
        max_actions: int = 12, window: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.executor, self.on_report = executor, on_report
        self.mode = mode if mode in policy.MODES else "équilibré"
        self.trust = trust or SignatureTrust()
        self.baseline = baseline or Baseline()
        self.max_actions, self.window, self.clock = max_actions, window, clock
        self.paused = False
        self._order = itertools.count()
        self.stats = {"signaux": 0, "actions": 0, "refus": 0, "erreurs": 0, "patrouilles": 0}
        self.journal: deque[Entry] = deque(maxlen=MAX_JOURNAL)
        self._recent: deque[float] = deque()
        self._done: dict[tuple, float] = {}
        self._noted: dict[tuple, float] = {}
        self._queue: queue.PriorityQueue = queue.PriorityQueue()
        self.stop_event = threading.Event()
        self._patrol_now = threading.Event()
        self._threads: list[threading.Thread] = []
        self.monitor: AIMonitor | None = None
        self.scan: Callable[[list[Path], bool], list] | None = None
        self.patrol_targets: Callable[[], list[Path]] = lambda: []
        self.deep_targets: Callable[[], list[Path]] = lambda: []
        self.patrol_every, self.deep_every, self.first_patrol = 1800.0, 86400.0, 60.0

    # --- entrées (appelables depuis n'importe quel fil) ---------------------------
    def _put(self, priority: int, kind: str, payload) -> None:
        self._queue.put((priority, next(self._order), kind, payload))

    def submit_findings(self, findings) -> None:
        self._put(1, "findings", tuple(findings))

    def submit_ai(self, event: AIEvent) -> None:
        # Defender coupé et rançongiciel passent avant les analyses de signatures.
        self._put(0 if event.score >= 90 else 2, "ai", event)

    def submit_canary(self, message: str) -> None:
        self._put(0, "canary", message)

    # --- cycle de vie -------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return any(t.is_alive() for t in self._threads)

    def start(self, backend=None, connections=None, defender_ok=None) -> None:
        if self.is_running:
            return
        self.stop_event.clear()
        if backend is not None:
            self.monitor = AIMonitor(backend, self.submit_ai, baseline=self.baseline,
                                     connections=connections, defender_ok=defender_ok)
            self.monitor.start()
        workers = [("sentinelle-autopilote", self._work)]
        if self.scan is not None:
            workers.append(("sentinelle-patrouille", self._patrol))
        self._threads = [threading.Thread(target=target, name=name, daemon=True)
                         for name, target in workers]
        for thread in self._threads:
            thread.start()
        self._report("info", "autopilote", "-", f"démarré en mode « {self.mode} »")

    def stop(self) -> None:
        self.stop_event.set()
        self._patrol_now.set()
        if self.monitor is not None:
            self.monitor.stop()

    def set_mode(self, mode: str) -> None:
        if mode in policy.MODES:
            self.mode = mode
            self._report("info", "mode", mode, policy.DESCRIPTIONS[mode])

    def pause(self, paused: bool = True) -> None:
        self.paused = paused
        if not paused:
            self._recent.clear()
        self._report("info", "pause" if paused else "reprise", "-", "")

    def patrol_now(self) -> None:
        self._patrol_now.set()

    # --- rapport ---------------------------------------------------------------------------
    def _report(self, kind: str, action: str, target: str, detail: str) -> None:
        entry = Entry(datetime.now().strftime("%H:%M:%S"), kind, action, target, detail)
        self.journal.append(entry)
        try:
            self.on_report(entry)
        except Exception:  # un affichage défaillant ne doit jamais arrêter la protection
            pass

    # --- décisions ---------------------------------------------------------------------------
    def _work(self) -> None:
        while not self.stop_event.is_set():
            try:
                _priority, _n, kind, payload = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.handle(kind, payload)
            except Exception as error:
                self.stats["erreurs"] += 1
                self._report("erreur", "autopilote", kind, f"décision impossible : {error}")

    def handle(self, kind: str, payload) -> None:
        """Traite un signal ; public pour pouvoir être testé sans fil."""
        self.stats["signaux"] += 1
        if kind == "findings":
            actions = policy.plan_findings(self.mode, payload)
            self._note_findings(payload, actions)
        elif kind == "ai":
            actions = self._plan_ai(payload)
        elif kind == "canary":
            self._report("info", "rançongiciel ?", "-", payload)
            actions = policy.plan_canary(self.mode)
        else:
            return
        for action in actions:
            self._execute(action)

    def _note_findings(self, findings, actions) -> None:
        planned = {a.target for a in actions}
        now = self.clock()
        for finding in findings:
            key = (finding.path, finding.category)
            if now - self._noted.get(key, -1e9) < 3600:
                continue  # déjà signalé récemment : pas de doublon à chaque patrouille
            if finding.path not in planned and finding.severity != "Information":
                self._noted[key] = now
                self._report("info", "à examiner", finding.path,
                             f"{finding.category} ({finding.severity}) : {finding.reason}"[:300])

    def _plan_ai(self, event: AIEvent):
        if event.kind == "erreur":
            self._report("erreur", "IA", "-", event.message)
            return []
        if event.kind == "arret":
            self._report("erreur", "IA", "-", "la surveillance IA s'est arrêtée")
            return []
        self._report("info", "IA", event.process.name if event.process else "-", event.message)
        if event.process is not None:
            signed = False
            if event.score >= 60 and event.process.image:
                signed = self.trust.is_signed(event.process.image)
                if signed is True:
                    self._report("info", "ignoré", event.process.name,
                                 "signature numérique valide : traité comme normal")
                elif signed is None:
                    self._report("info", "indéterminé", event.process.name,
                                 "signature impossible à vérifier : aucune action")
            return policy.plan_process(self.mode, event.process, event.score,
                                       event.reasons or (event.message,), signed)
        if event.entry is not None:
            image = executable_of(event.entry.command)
            signed = self.trust.is_signed(image) if image and os.path.exists(image) else False
            if signed is not False:
                self._report("info", "ignoré", event.entry.name,
                             "démarrage signé ou impossible à vérifier : aucune action")
            return policy.plan_startup(self.mode, event.entry, event.score, signed)
        if "Defender" in event.message and event.score >= 90:
            return policy.plan_defender(self.mode)
        return []

    def _over_budget(self) -> bool:
        now = self.clock()
        while self._recent and now - self._recent[0] > self.window:
            self._recent.popleft()
        return len(self._recent) >= self.max_actions

    def _key(self, action: policy.Action) -> tuple:
        process = action.process
        if process is not None:
            return (action.kind, os.path.normcase(action.target), process.pid, process.created)
        if action.entry is not None:
            return (action.kind, action.entry.name, action.entry.command)
        return (action.kind, os.path.normcase(action.target))

    def _execute(self, action: policy.Action) -> None:
        if self.paused:
            self._report("refus", action.kind, action.target, "autopilote en pause")
            return
        key = self._key(action)
        now = self.clock()
        self._done = {k: t for k, t in self._done.items() if now - t < 120}
        if key in self._done and action.kind not in ("panic", "enable_defender"):
            return
        if self._over_budget() and not action.certain:
            self.paused = True
            self.stats["refus"] += 1
            self._report("erreur", "SÉCURITÉ", action.target,
                         f"plus de {self.max_actions} actions en {int(self.window)} s : "
                         "autopilote mis en pause (fausses alertes possibles). "
                         "Vérifie le journal puis reprends.")
            return
        self._done[key] = now
        ex = self.executor
        try:
            if action.kind == "freeze":
                detail = ex.freeze(action.process)
            elif action.kind == "block_network":
                detail = ex.block_network(action.target)
            elif action.kind == "neutralize":
                detail = ex.neutralize(action.target, action.sha)
            elif action.kind == "disable_startup":
                detail = ex.disable_startup(action.entry)
            elif action.kind == "enable_defender":
                detail = ex.enable_defender()
            elif action.kind == "panic":
                detail = ex.panic()
            else:
                return
        except Exception as error:
            self.stats["refus"] += 1
            self._done.pop(key, None)  # une panne temporaire peut être retentée
            self._report("refus", action.kind, action.target, f"{action.reason} → {error}")
            return
        self.stats["actions"] += 1
        self._recent.append(self.clock())
        self._report("action", action.kind, action.target, f"{detail} ({action.reason})")

    def approve(self, path: str) -> int:
        """Faux positif : reprend les processus, n'agira plus sur ce programme."""
        from remediation import AllowList

        released = self.executor.release(path)  # d'abord : le programme doit repartir
        try:
            self.baseline.add([path])
            from remediation import _sha256

            AllowList().add(_sha256(Path(path)))
        except (OSError, ValueError):
            self._report("erreur", "approbation", path, "liste d'exceptions non mise à jour")
        self._done = {k: t for k, t in self._done.items() if os.path.normcase(path) not in k}
        self._report("info", "approuvé", path, f"{released} processus repris")
        return released

    def undo_all(self) -> None:
        try:
            self._done.clear()
            self._report("action", "annulation", "-", self.executor.undo_all())
        except Exception as error:
            self._report("erreur", "annulation", "-", str(error))

    # --- patrouille ----------------------------------------------------------------------------
    def _patrol(self) -> None:
        deadline = time.monotonic() + self.first_patrol
        deep_at = time.monotonic() + 1200.0
        while not self.stop_event.is_set():
            forced = self._patrol_now.wait(max(0.0, deadline - time.monotonic()))
            if self.stop_event.is_set():
                return
            self._patrol_now.clear()
            if self.paused and not forced:
                deadline = time.monotonic() + 60
                continue
            deep = time.monotonic() >= deep_at
            try:
                self.patrol_once(deep)
            except Exception as error:
                self.stats["erreurs"] += 1
                self._report("erreur", "patrouille", "-", str(error))
            if deep:
                deep_at = time.monotonic() + self.deep_every
            deadline = time.monotonic() + self.patrol_every

    def patrol_once(self, deep: bool = False) -> None:
        try:
            targets = (self.deep_targets() if deep else self.patrol_targets())
            self._report("debug", "patrouille", "complète" if deep else "rapide",
                         f"{len(targets)} cible(s)")
            findings = self.scan(list(targets), deep) if targets else []
        except Exception as error:
            self.stats["erreurs"] += 1
            self._report("erreur", "patrouille", "-", str(error))
            return
        self.stats["patrouilles"] += 1
        serious = [f for f in findings if f.severity != "Information"]
        self._report("debug", "patrouille", "terminée", f"{len(serious)} signalement(s)")
        if serious:
            self.submit_findings(serious)
