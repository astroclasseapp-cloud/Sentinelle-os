"""« Cerbère » : moteur local d'évaluation du risque des programmes en cours.

Ce n'est pas un modèle d'apprentissage profond ni un nuage : c'est un score expliqué,
calculé sur ton PC, qui additionne des indices (emplacement, nom, ligne de commande,
filiation, nouveauté, réseau). Un score élevé veut dire « à examiner », pas « virus ».
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
from dataclasses import dataclass
from pathlib import PurePath
from typing import Callable, Iterable

from analysis_tools import command_risks, location_risks
from remediation import CRITICAL_PROCESSES, INTERPRETERS, _write_json
from scan_cache import default_data_directory

WATCH, SUSPECT = 30, 60
DOCUMENT_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
                 "acrord32.exe", "acrobat.exe", "foxitreader.exe", "onenote.exe"}
SHELLS = INTERPRETERS | {"certutil.exe", "bitsadmin.exe", "msiexec.exe", "curl.exe"}
_USER_ZONES = ("\\appdata\\", "\\downloads\\", "\\users\\public\\", "\\temp\\")


@dataclass(frozen=True)
class Assessment:
    score: int
    reasons: tuple[str, ...]

    @property
    def level(self) -> str:
        return "suspect" if self.score >= SUSPECT else "à surveiller" if self.score >= WATCH else "normal"


@dataclass(frozen=True)
class AIEvent:
    kind: str  # "info", "alerte" ou "erreur"
    message: str
    score: int = 0
    process: object = None
    entry: object = None
    reasons: tuple[str, ...] = ()


def executable_of(command: str) -> str:
    """Programme principal d'une ligne de démarrage (entre guillemets ou jusqu'à .exe)."""
    command = os.path.expandvars(command.strip())
    if command.startswith('"'):
        return command[1:].split('"', 1)[0]
    match = re.match(r"(.+?\.(?:exe|lnk|bat|cmd|ps1|vbs|js|scr|com))(?:\s|$)", command, re.I)
    return match.group(1) if match else command.split(" ", 1)[0]


def startup_risks(command: str) -> list[str]:
    """Indices graves pour un démarrage : AppData seul est banal (Discord, Teams, OneDrive…)."""
    risks = [r for r in command_risks(command) if "modifiable" not in r]
    risks += location_risks(executable_of(command))
    return risks


def looks_random(stem: str) -> bool:
    """Nom du genre « xk3j9qzpw2 » (souvent généré par un programme malveillant)."""
    stem = stem.lower()
    if len(stem) < 8 or not stem.isalnum():
        return False
    if re.fullmatch(r"[0-9a-f]{8,}", stem):
        return True
    letters = [c for c in stem if c.isalpha()]
    vowels = sum(c in "aeiouy" for c in letters)
    digits = sum(c.isdigit() for c in stem)
    return (len(letters) >= 6 and vowels / len(letters) < 0.2) or digits / len(stem) > 0.4


def is_public_address(address: str) -> bool:
    host = address.rsplit(":", 1)[0].strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified)


class Baseline:
    """Programmes que tu as déclarés normaux (apprentissage ou approbation)."""

    def __init__(self, directory=None) -> None:
        self.file = (directory or default_data_directory()) / "ia_base.json"
        self._lock = threading.Lock()

    def load(self) -> set[str]:
        try:
            value = json.loads(self.file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return set()
        if not isinstance(value, list):
            raise ValueError("Fichier d'apprentissage invalide.")
        return {str(item) for item in value}

    @property
    def exists(self) -> bool:
        return self.file.exists()

    def add(self, images: Iterable[str]) -> int:
        with self._lock:
            known = self.load()
            new = {os.path.normcase(i) for i in images if i} - known
            _write_json(self.file, sorted(known | new))
            return len(new)

    def clear(self) -> None:
        with self._lock:
            _write_json(self.file, [])


def assess(process, by_pid: dict, known: set[str], remote: Iterable[str] = (),
           signed: bool | None = False) -> Assessment:
    """Score de 0 à 100 avec la liste des raisons."""
    points: list[tuple[int, str]] = []
    name = process.name.lower()
    image = process.image or ""
    lowered = image.replace("/", "\\").lower()
    for risk in location_risks(image, process.name):
        weight = 45 if risk.startswith("IMPOSTEUR") else 40 if "double" in risk else 22
        points.append((weight, risk))
    for risk in command_risks(process.command):
        points.append((35 if "encodé" in risk else 12, risk))
    parent = by_pid.get(process.parent)
    if parent and parent.created and process.created >= parent.created:
        if parent.name.lower() in DOCUMENT_APPS and name in SHELLS:
            points.append((50, f"lancé par {parent.name} (un document ne devrait pas lancer {name})"))
        if name == "svchost.exe" and parent.name.lower() != "services.exe":
            points.append((50, "svchost.exe ne descend pas de services.exe"))
    if looks_random(PurePath(name).stem):
        points.append((15, "nom d'apparence aléatoire"))
    in_user_zone = any(zone in lowered for zone in _USER_ZONES)
    if known and image and os.path.normcase(image) not in known and in_user_zone:
        points.append((15, "programme jamais vu sur ce PC"))
    if any(is_public_address(address) for address in remote) and (in_user_zone or points):
        points.append((15, "connecté à Internet"))
    score = min(100, sum(weight for weight, _ in points))
    if signed is True and not any(r.startswith("IMPOSTEUR") for _, r in points):
        score = max(0, score - 50)
        points.append((-50, "signature numérique valide"))
    if known and os.path.normcase(image) in known:
        score = max(0, score - 40)
        points.append((-40, "déclaré normal par toi"))
    return Assessment(score, tuple(reason for _, reason in points))


def assess_all(processes: list, known: set[str], connections: dict | None = None) -> list[tuple]:
    by_pid = {p.pid: p for p in processes}
    connections = connections or {}
    rows = [(p, assess(p, by_pid, known, connections.get(p.pid, ()))) for p in processes
            if p.pid > 4 and p.name.lower() not in ("registry", "memory compression")]
    return sorted(rows, key=lambda row: (-row[1].score, row[0].name.lower()))


class AIMonitor:
    """Surveille les nouveaux programmes, le démarrage automatique et l'état de Defender."""

    def __init__(self, backend, on_event: Callable[[AIEvent], None], *, baseline: Baseline | None = None,
                 connections: Callable[[], dict] | None = None,
                 defender_ok: Callable[[], bool | None] | None = None,
                 interval: float = 4.0, slow_every: int = 8) -> None:
        self.backend, self.on_event = backend, on_event
        self.baseline = baseline or Baseline()
        self.connections, self.defender_ok = connections, defender_ok
        self.interval, self.slow_every = interval, slow_every
        self._seen: set[tuple[int, int]] = set()
        self._startup: dict = {}
        self._startup_known = False
        self._defender_was_ok: bool | None = None
        self._cycle = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if not self.is_running:
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, daemon=True, name="sentinelle-ia")
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _startup_entries(self) -> dict | None:
        """None si la lecture est partielle : on garde alors l'état précédent."""
        entries, errors = self.backend.persistence(include_system=False)
        if errors:
            return None
        return {(e.kind, e.name, e.command): e for e in entries if e.enabled}

    def prime(self) -> None:
        self._seen = {(p.pid, p.created) for p in self.backend.processes()}
        try:
            first = self._startup_entries()
        except OSError:
            first = None
        self._startup = first or {}
        self._startup_known = first is not None
        try:
            if not self.baseline.exists:
                # Première utilisation : ce qui tourne déjà est la référence « normale ».
                self.baseline.add(p.image for p in self.backend.processes())
        except (OSError, ValueError):
            pass
        if self.defender_ok:
            self._defender_was_ok = self.defender_ok()

    def poll(self) -> None:
        self._cycle += 1
        current = self.backend.processes()
        fresh = [p for p in current if (p.pid, p.created) not in self._seen]
        if fresh:
            detailed = {(p.pid, p.created): p for p in
                        self.backend.detailed_processes([p.pid for p in fresh])}
            known = self.baseline.load()
            everything = [detailed.get((p.pid, p.created), p) for p in current]
            by_pid = {p.pid: p for p in everything}
            remote: dict = {}
            for process in (detailed.get((p.pid, p.created), p) for p in fresh):
                if process.pid <= 4:
                    continue
                result = assess(process, by_pid, known)
                if result.score >= WATCH and self.connections:
                    remote = remote or self.connections()
                    result = assess(process, by_pid, known, remote.get(process.pid, ()))
                if result.score >= WATCH:
                    self.on_event(AIEvent(
                        "alerte" if result.score >= SUSPECT else "info",
                        f"{result.level.upper()} {result.score}/100 : {process.name} "
                        f"(PID {process.pid}) — " + " ; ".join(result.reasons[:3]),
                        result.score, process, reasons=result.reasons,
                    ))
        self._seen = {(p.pid, p.created) for p in current}
        if self._cycle % self.slow_every == 0:
            self._slow_checks()

    def _slow_checks(self) -> None:
        try:
            keys = self._startup_entries()
        except OSError:
            keys = None
        if keys is None:  # lecture partielle : aucune comparaison, l'état précédent est gardé
            keys = self._startup
        elif not self._startup_known:
            self._startup, self._startup_known = keys, True
        for kind, name, command in sorted(set(keys) - set(self._startup)):
            risk = startup_risks(command)
            self.on_event(AIEvent(
                "alerte", f"NOUVEAU DÉMARRAGE AUTOMATIQUE ({kind}) : {name} → {command}"
                + (" — " + ", ".join(risk[:2]) if risk else ""), 70 if risk else 40,
                entry=keys[(kind, name, command)], reasons=tuple(risk),
            ))
        self._startup = keys
        if self.defender_ok and self._cycle % (self.slow_every * 4) == 0:
            state = self.defender_ok()
            if self._defender_was_ok and state is False:
                self.on_event(AIEvent("alerte", "Microsoft Defender vient d'être DÉSACTIVÉ "
                                                "(un virus le fait souvent). Réactive-le.", 90))
            if state is not None:
                self._defender_was_ok = state

    def _run(self) -> None:
        try:
            self.prime()
            self.on_event(AIEvent("info", "Surveillance IA active."))
            while not self._stop.wait(self.interval):
                try:
                    self.poll()
                except Exception as error:
                    self.on_event(AIEvent("erreur", f"Passage IA incomplet : {error}"))
        except Exception as error:
            self.on_event(AIEvent("erreur", f"Surveillance IA interrompue : {error}"))
        finally:
            self.on_event(AIEvent("arret", "Surveillance IA arrêtée.", process=self))


def safe_to_freeze(process) -> bool:
    """Un processus qu'on peut figer sans risque pour Windows ou Sentinelle."""
    from remediation import protection_reason

    from remediation import _windows_folder, _within

    if not process.image or process.pid <= 4 or process.pid in (os.getpid(), os.getppid()):
        return False
    if protection_reason(process.image) is not None:
        return False
    if process.name.lower() in CRITICAL_PROCESSES:
        # Un « svchost.exe » hors du dossier Windows est un imposteur : on peut le figer.
        windows = _windows_folder()
        return bool(windows) and not _within(process.image, windows)
    return True
