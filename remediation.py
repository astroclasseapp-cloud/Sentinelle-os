"""Neutralisation d'une menace : arrêter, désactiver au démarrage, isoler, retirer.

Chaque étape est rapportée. Rien n'est tenté sur les fichiers protégés (Windows,
Defender, Sentinelle) ni sur un fichier dont le contenu a changé depuis l'analyse.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from scan_cache import default_data_directory
from winsys import PersistenceEntry, ProcessInfo
from linuxsys import default_backend

# Processus qu'on n'arrête jamais, même s'ils descendent d'une menace.
CRITICAL_PROCESSES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe",
    "fontdrvhost.exe", "msmpeng.exe", "memory compression",
}
INTERPRETERS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "python.exe", "pythonw.exe",
    "java.exe", "javaw.exe", "node.exe",
}
_BEFORE = (" ", '"', "'", "=", ":", ",", ">", "&", "(")
_AFTER = (" ", '"', "'", ",", "<", ">", "&", "|", ")", ";", "\0")
_ROOT_SYSTEM_FILES = {"bootmgr", "pagefile.sys", "hiberfil.sys", "swapfile.sys"}


class ProtectedPath(ValueError):
    pass


@dataclass
class Report:
    path: str
    steps: list[str] = field(default_factory=list)
    removed: bool = False
    pending_reboot: bool = False
    quarantined: bool = False
    needs_admin: bool = False

    def add(self, ok: bool, message: str) -> None:
        self.steps.append(("[OK] " if ok else "[!!] ") + message)

    @property
    def verdict(self) -> str:
        if self.pending_reboot:
            return "REDÉMARRAGE REQUIS pour terminer la suppression"
        if self.removed:
            return "NEUTRALISÉ" + ("" if self.quarantined else " (disparu avant la copie)")
        return "ÉCHEC : le fichier est toujours présent"


_BACKUP_LOCK = threading.RLock()
_ALLOW_LOCK = threading.Lock()
_SHORT_PATH = re.compile(r'[a-z]:\\[^"<>|*?]*?~\d[^"<>|*?]*?(?=$|"|,| [/-])', re.I)


def _plain(path: str | os.PathLike[str]) -> str:
    """Retire les préfixes de chemin étendus qui contourneraient les comparaisons."""
    text = os.fspath(path)
    for prefix, replacement in (("\\\\?\\UNC\\", "\\\\"), ("\\\\?\\", ""), ("\\\\.\\", "")):
        if text.upper().startswith(prefix.upper()):
            return replacement + text[len(prefix):]
    return text


def _norm(path: str | os.PathLike[str]) -> str:
    return os.path.normcase(os.path.realpath(_plain(path)))


def is_network_path(path: str | os.PathLike[str]) -> bool:
    return _plain(path).replace("/", "\\").startswith("\\\\")


def _is_inside(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _within(path: str | os.PathLike[str], root: str) -> bool:
    """path est-il dans root ? Résiste aux liens, jonctions et noms courts."""
    current, root = _norm(path), _norm(root)
    if _is_inside(current, root):
        return True
    if not os.path.exists(root):
        return False
    while True:
        try:
            if os.path.samefile(current, root):
                return True
        except OSError:
            pass
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent


def _windows_folder() -> str | None:
    return os.environ.get("SystemRoot") or os.environ.get("WINDIR")


def installed_location(path: str | os.PathLike[str]) -> bool:
    """Windows ou programme installé : jamais d'action sans confirmation."""
    windows = _windows_folder()
    if windows and _within(path, windows):
        return not _within(path, os.path.join(windows, "Temp"))
    roots = [os.environ.get(n) for n in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        roots.append(os.path.join(local, "Programs"))
    return any(root and _within(path, root) for root in roots)


def _present(path: Path) -> bool:
    """Faux seulement si le fichier est réellement absent (pas en cas d'accès refusé)."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def protection_reason(path: str | os.PathLike[str]) -> str | None:
    """Raison pour laquelle un fichier ne doit jamais être retiré, sinon None."""
    if is_network_path(path):
        return "fichier sur le réseau (traite-le sur l'ordinateur qui l'héberge)"
    candidate = _norm(path)
    windows = _windows_folder()
    if windows and _within(candidate, windows) and not _within(
        candidate, os.path.join(windows, "Temp")
    ):
        return "fichier du dossier Windows (utilise Defender ou « sfc /scannow »)"
    for variable, folder in (
        ("ProgramFiles", "Windows Defender"),
        ("ProgramW6432", "Windows Defender"),
        ("ProgramData", "Microsoft/Windows Defender"),
    ):
        base = os.environ.get(variable)
        if base and _within(candidate, os.path.join(base, folder)):
            return "fichier de Microsoft Defender"
    if candidate == _norm(sys.executable):
        return "programme en cours d'utilisation par Sentinelle"
    own = _norm(Path(__file__).parent)
    bundle = getattr(sys, "_MEIPASS", None)
    if (
        os.path.dirname(candidate) == own
        and Path(candidate).suffix.lower() in (".py", ".pyc", ".json", ".bat")
    ) or any(
        _is_inside(candidate, os.path.join(own, name)) for name in ("__pycache__", "tests")
    ) or (bundle and _within(candidate, bundle)):
        return "fichier de Sentinelle"
    if _within(candidate, str(default_data_directory())):
        return "données de Sentinelle"
    parent = os.path.dirname(candidate)
    if os.path.dirname(parent) == parent and Path(candidate).name.lower() in _ROOT_SYSTEM_FILES:
        return "fichier système"
    return None


def expand_short_names(text: str) -> str:
    """Transforme les noms courts (PROGRA~1) en noms longs, sous Windows."""
    if os.name != "nt" or "~" not in text:
        return text
    import ctypes

    def replace(match) -> str:
        buffer = ctypes.create_unicode_buffer(32768)
        if ctypes.windll.kernel32.GetLongPathNameW(match.group(0), buffer, 32768):
            return buffer.value
        return match.group(0)

    return _SHORT_PATH.sub(replace, text)


def _comparable(text: str) -> str:
    return expand_short_names(os.path.expandvars(text).replace("/", "\\")).lower()


def command_references(command: str, path: str) -> bool:
    """La ligne de commande désigne-t-elle exactement ce fichier ?"""
    if not command or not path:
        return False
    text = _comparable(command)
    target = str(path).replace("/", "\\").lower()
    # Sans extension, « C:\x\tool » ne doit pas désigner « C:\x\tool Files\a.exe ».
    has_extension = "." in target.rsplit("\\", 1)[-1]
    start = text.find(target)
    while start >= 0:
        end = start + len(target)
        if start == 0 or text[start - 1] in _BEFORE:
            if end == len(text) or text[end] in ('"', "'"):
                return True
            if text[end] in _AFTER and (
                has_extension or text[end : end + 2] in (" -", " /")
            ):
                return True
        start = text.find(target, start + 1)
    return False


def related_processes(
    processes: Iterable[ProcessInfo], path: str, own_pids: set[int]
) -> list[ProcessInfo]:
    """Processus du fichier, interpréteurs qui l'exécutent, et leurs enfants."""
    everything = list(processes)
    target = str(path).replace("/", "\\").lower()

    def allowed(item: ProcessInfo) -> bool:
        if item.pid <= 4 or item.pid in own_pids:
            return False
        return item.name.lower() not in CRITICAL_PROCESSES or (
            item.image.replace("/", "\\").lower() == target
        )

    selected: dict[int, ProcessInfo] = {}
    for item in everything:
        image = _comparable(item.image)
        if allowed(item) and (
            image == target
            or (item.name.lower() in INTERPRETERS
                and command_references(item.command, path))
        ):
            selected[item.pid] = item
    grew = True
    while grew:
        grew = False
        for item in everything:
            parent = selected.get(item.parent)
            # La date de création écarte les PID réutilisés par un autre programme.
            if (parent and item.pid not in selected and allowed(item)
                    and parent.created and item.created >= parent.created):
                selected[item.pid] = item
                grew = True
    return list(selected.values())


def _shortcut_references(shortcut: str, path: str) -> bool:
    try:
        with open(shortcut, "rb") as file:
            data = file.read(65536)
    except OSError:
        return False
    needle = str(path).replace("/", "\\").lower()
    # Un .lnk mélange texte UTF-16 et texte « ANSI » : on essaie les deux.
    for text in (
        data.decode("utf-16-le", "ignore"), data[1:].decode("utf-16-le", "ignore"),
        data.decode("cp1252", "ignore"),
    ):
        text = text.lower()
        start = text.find(needle)
        while start >= 0:
            after = text[start + len(needle) : start + len(needle) + 1]
            if not after or not (after.isalnum() or after in "._- \\~("):
                return True
            start = text.find(needle, start + 1)
    return False


def persistence_references(entry: PersistenceEntry, path: str) -> bool:
    if command_references(entry.command, path):
        return True
    if entry.kind == "dossier" and entry.command.lower().endswith(".lnk"):
        return _shortcut_references(entry.command, path)
    return False


def _write_json(file: Path, value) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    temporary = file.with_name(f"{file.name}.{os.urandom(4).hex()}.tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    os.replace(temporary, file)


def _read_list(file: Path) -> list:
    try:
        value = json.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    if not isinstance(value, list):
        raise ValueError(f"Fichier de données invalide : {file}")
    return value


class PersistenceBackups:
    def __init__(self, directory: Path | None = None) -> None:
        self.directory = directory or default_data_directory() / "Demarrage"
        self.file = self.directory / "sauvegardes.json"

    def load(self) -> list[dict]:
        return _read_list(self.file)

    def save(self, records: list[dict]) -> None:
        _write_json(self.file, records)

    def disable(self, backend, entry: PersistenceEntry) -> None:
        if not entry.enabled:
            raise ValueError("Cette entrée est déjà désactivée.")
        with _BACKUP_LOCK:
            records = self.load()
            record = backend.describe_persistence(entry, self.directory)
            record["id"] = os.urandom(8).hex()
            # La sauvegarde est écrite AVANT toute modification.
            self.save([*records, record])
            backend.apply_disable(record)

    def restore(self, backend, identifier: str) -> None:
        with _BACKUP_LOCK:
            records = self.load()
            match = next((r for r in records if r.get("id") == identifier), None)
            if match is None:
                raise ValueError("Cette sauvegarde n'existe plus.")
            backend.restore_persistence(match)
            self.save([r for r in records if r is not match])


class AllowList:
    """Fichiers que tu as restaurés : plus aucune action automatique sur eux."""

    def __init__(self, directory: Path | None = None) -> None:
        self.file = (directory or default_data_directory()) / "autorises.json"

    def load(self) -> set[str]:
        return {str(value).lower() for value in _read_list(self.file)}

    def add(self, sha256: str) -> None:
        with _ALLOW_LOCK:
            _write_json(self.file, sorted(self.load() | {sha256.lower()}))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _blocked_by_antivirus(error: OSError) -> bool:
    # open() ne transmet pas toujours le code Windows : errno 22 en tient lieu.
    return getattr(error, "winerror", None) in (225, 226) or (
        os.name == "nt" and error.errno == 22
    )


class Neutralizer:
    def __init__(
        self, backend=None, store=None, backups: PersistenceBackups | None = None,
        pause: float = 0.4, allowed: AllowList | None = None,
    ) -> None:
        self.backend = backend or default_backend()
        self._store = store
        self.backups = backups or PersistenceBackups()
        self.allowed = allowed or AllowList()
        self.pause = pause

    @property
    def store(self):
        if self._store is None:
            from quarantine import QuarantineStore

            self._store = QuarantineStore()
        return self._store

    def neutralize(
        self, path: str | os.PathLike[str], expected_sha256: str | None = None,
        unattended: bool = False,
    ) -> Report:
        """unattended=True : action automatique, avec des refus supplémentaires."""
        report = Report(str(path))
        raw = Path(path)
        try:
            if is_network_path(raw):
                raise ProtectedPath("fichier sur le réseau")
            if raw.is_symlink():
                raise ProtectedPath("les liens symboliques ne sont pas traités")
            source = raw.resolve(strict=True)
            information = source.stat()
            if not stat.S_ISREG(information.st_mode):
                raise ProtectedPath("ce n'est pas un fichier ordinaire")
            reason = protection_reason(source)
            if reason:
                raise ProtectedPath(reason)
            if unattended and (installed_location(source) or information.st_nlink > 1):
                raise ProtectedPath("programme installé ou fichier partagé : "
                                    "confirmation manuelle obligatoire")
        except (OSError, ProtectedPath) as error:
            report.add(False, f"Refusé : {error}")
            return report
        report.path = str(source)
        expected = (expected_sha256 or "").lower() or None
        # Les processus et le démarrage peuvent citer le chemin d'origine ou résolu.
        names = tuple(dict.fromkeys((str(source), os.path.abspath(str(raw)))))

        # 1. Vérifier le contenu avant toute action.
        verified = self._verify(source, expected, report)
        if verified is False:
            return report
        if unattended:
            try:
                allowed = self.allowed.load()
            except (OSError, ValueError) as error:
                report.add(False, f"Liste des fichiers autorisés illisible : {error}")
                return report
            if not verified or verified in allowed:
                report.add(False, "Fichier restauré par toi ou non vérifiable : "
                                  "aucune action automatique.")
                return report

        # 2. Figer les processus liés, couper le démarrage, puis arrêter.
        targets = self._find_processes(names, report)
        if targets == []:
            report.add(True, "Aucun processus lié en cours.")
        frozen = self._suspend(targets or [], report)
        try:
            if verified is None:
                self._terminate(targets or [], frozen, report)
                verified = self._verify(source, expected, report)
                if not verified:
                    report.add(False, "Contenu impossible à vérifier : fichier conservé.")
                    report.needs_admin = not self.backend.is_admin()
                    return report
            self._cut_persistence(source, names, report)
            self._terminate(targets or [], frozen, report)
            # Un second passage attrape un processus relancé entre-temps.
            known = {item.pid for item in targets or []}
            again = [p for p in self._find_processes(names, report) or []
                     if p.pid not in known]
            if again:
                more = self._suspend(again, report)
                frozen.update(more)
                self._terminate(again, frozen, report)
        finally:
            # Rien ne doit rester figé sans que tu le saches.
            for item in list(frozen.values()):
                try:
                    self.backend.resume(item)
                    report.add(False, f"{item.name} ({item.pid}) n'a pas pu être arrêté "
                                      "et a été relancé.")
                except OSError as error:
                    report.add(False, f"{item.name} ({item.pid}) reste figé : {error}")
        digest = verified

        # 3. Enlever les attributs qui bloquent la suppression.
        try:
            self.backend.clear_attributes(source)
            report.add(True, "Attributs lecture seule / caché / système retirés.")
        except OSError as error:
            report.add(False, f"Attributs inchangés : {error}")

        # 4. Copie chiffrée puis retrait de l'original.
        if not self._quarantine(source, digest, report):
            if not _present(source):
                report.removed = True
                report.needs_admin = False
                report.add(True, "Le fichier a disparu (probablement retiré par Defender).")
            return report
        if _present(source):
            self._force_remove(source, digest, report)
        else:
            report.removed = True

        # 5. Contrôle : un second programme peut recréer le fichier.
        if report.removed and not report.pending_reboot:
            time.sleep(self.pause)
            if _present(source):
                report.removed = False
                report.add(False, "Le fichier est réapparu : un autre programme le recrée. "
                                  "Lance une analyse hors ligne de Defender.")
        report.needs_admin = (
            not report.removed or report.pending_reboot
        ) and not self.backend.is_admin()
        return report

    def _verify(self, source: Path, expected: str | None, report: Report):
        """Renvoie l'empreinte, False si le fichier a changé, None s'il est illisible."""
        try:
            digest = _sha256(source)
        except OSError as error:
            if _blocked_by_antivirus(error):
                report.add(False, "Microsoft Defender bloque ce fichier : ouvre Sécurité Windows "
                                  "et laisse-le le supprimer.")
                return False
            report.add(False, f"Lecture impossible pour l'instant : {error}")
            if not self._take_ownership(source, report):
                return None
            try:
                digest = _sha256(source)
            except OSError as second:
                report.add(False, f"Toujours illisible : {second}")
                return None
        if expected and digest != expected:
            report.add(False, "Le fichier a changé depuis l'analyse : relance l'analyse.")
            return False
        return digest

    def _take_ownership(self, source: Path, report: Report) -> bool:
        if not self.backend.is_admin():
            return False
        try:
            if os.stat(source).st_nlink > 1 or installed_location(source):
                report.add(False, "Droits non modifiés : programme installé ou fichier partagé.")
                return False
            self.backend.take_ownership(source)
        except OSError as error:
            report.add(False, f"Droits inchangés : {error}")
            return False
        report.add(True, "Droits sur le fichier récupérés (ils restent modifiés).")
        return True

    def _find_processes(self, names: tuple[str, ...], report: Report):
        """Liste des processus liés, ou None si la vérification est impossible."""
        try:
            processes = self.backend.detailed_processes()
        except OSError as error:
            report.add(False, f"Processus non vérifiés : {error}")
            return None
        warning = getattr(self.backend, "command_lines_error", "")
        if warning:
            message = f"[!!] Scripts en cours non vérifiés : {warning}"
            if message not in report.steps:
                report.steps.append(message)
        found = {}
        for name in names:
            for item in related_processes(processes, name, {os.getpid(), os.getppid()}):
                found[item.pid] = item
        return list(found.values())

    def _suspend(self, targets: list, report: Report) -> dict:
        frozen = {}
        for item in targets:
            try:
                self.backend.suspend(item)
                frozen[item.pid] = item
            except OSError as error:
                report.add(False, f"Suspension de {item.name} ({item.pid}) : {error}")
        return frozen

    def _terminate(self, targets: list, frozen: dict, report: Report) -> None:
        stopped = getattr(report, "_stopped", set())
        for item in targets:
            if item.pid in stopped:
                continue
            try:
                self.backend.terminate(item)
            except OSError as error:
                report.add(False, f"{item.name} ({item.pid}) résiste : {error}")
                continue
            stopped.add(item.pid)
            frozen.pop(item.pid, None)
            report.add(True, f"Processus arrêté : {item.name} (PID {item.pid}).")
        report._stopped = stopped

    def _cut_persistence(self, source: Path, names: tuple[str, ...], report: Report) -> None:
        try:
            entries, errors = self.backend.persistence()
        except OSError as error:
            report.add(False, f"Démarrage automatique non vérifié : {error}")
            return
        for error in errors:
            report.add(False, f"Démarrage partiellement vérifié : {error}")
        for entry in entries:
            if not entry.enabled or not any(persistence_references(entry, n) for n in names):
                continue
            if entry.kind == "dossier":
                try:
                    itself = os.path.samefile(entry.command, source)
                except OSError:
                    itself = False
                if itself:
                    # La quarantaine retire le fichier : pas de copie en clair ailleurs.
                    report.add(True, "Le fichier est dans le dossier de démarrage : "
                                     "il sera retiré avec la quarantaine.")
                    continue
            try:
                self.backups.disable(self.backend, entry)
                report.add(True, f"Démarrage désactivé ({entry.kind}) : {entry.name}.")
            except (OSError, ValueError, TypeError, KeyError) as error:
                report.add(False, f"Démarrage « {entry.name} » non désactivé : {error}")

    def _quarantine(self, source: Path, digest: str, report: Report) -> bool:
        error: Exception | None = None
        for attempt in range(2):
            try:
                _entry, removed, detail = self.store.quarantine_file(
                    source, expected_sha256=digest
                )
                report.quarantined = True
                report.add(True, "Copie chiffrée en quarantaine vérifiée.")
                if removed:
                    report.add(True, "Original supprimé.")
                else:
                    report.add(False, f"Suppression directe refusée : {detail}")
                return True
            except Exception as caught:  # sqlite3.Error, OSError, ValueError
                error = caught
                if (attempt == 0 and isinstance(caught, PermissionError)
                        and self._take_ownership(source, report)):
                    continue
                break
        report.add(False, f"Mise en quarantaine impossible : {error}")
        report.needs_admin = not self.backend.is_admin()
        return False

    def _force_remove(self, source: Path, digest: str, report: Report) -> None:
        """La copie existe : insister, désarmer par renommage, sinon au redémarrage."""
        try:
            if _sha256(source) != digest:
                report.add(False, "Le fichier vient de changer : il est conservé.")
                return
        except OSError as error:
            report.add(False, f"Nouvelle vérification impossible : {error}")
            return
        self._take_ownership(source, report)
        error: OSError | None = None
        for _attempt in range(4):
            try:
                self.backend.clear_attributes(source)
            except OSError:
                pass
            try:
                source.unlink()
                report.removed = True
                report.add(True, "Original supprimé après nouvelle tentative.")
                return
            except FileNotFoundError:
                report.removed = True
                return
            except OSError as caught:
                error = caught
                time.sleep(self.pause)
        report.add(False, f"Toujours verrouillé : {error}")
        # Windows autorise souvent le renommage d'un programme en cours d'exécution.
        target = source.with_name(f"{source.name}.{os.urandom(4).hex()}.neutralise")
        try:
            os.rename(source, target)
            report.add(True, f"Fichier désarmé (renommé en {target.name}).")
        except OSError as caught:
            report.add(False, f"Renommage refusé : {caught}")
            target = source
        if target != source:
            try:
                target.unlink()
                report.removed = True
                report.add(True, "Fichier renommé supprimé.")
                return
            except OSError:
                pass
        try:
            self.backend.delete_on_reboot(target)
            report.pending_reboot = True
            report.add(True, "Suppression programmée au prochain redémarrage.")
        except OSError as caught:
            report.add(False, f"Suppression au redémarrage impossible ({caught}). "
                              "Relance Sentinelle en administrateur.")
