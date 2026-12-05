"""Local, on-demand file scanner used by Sentinelle."""

from __future__ import annotations

import hashlib
import json
import lzma
import os
import re
import sqlite3
import stat
import threading
import time
import zipfile
import zlib
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Iterable, Iterator

from amsi import AmsiError, AmsiSession
from deep_analysis import pe_anomalies, suspicious_shortcut
from local_rules import LocalRule, load_local_rules, match_local_rules
from scan_cache import ScanCache
from threats import extra_threats


EICAR_TEST_PATTERN = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
CHUNK_SIZE = 1024 * 1024
PROGRESS_INTERVAL = 64
MAX_WORKERS = 16
GENERIC_SAMPLE = 64 * 1024
MAX_SCRIPT_SAMPLE = 1024 * 1024
MAX_PE_SAMPLE = 2 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 512
MAX_ARCHIVE_FILE_SIZE = 64 * 1024 * 1024
MAX_ARCHIVE_MEMBER_SIZE = 20 * 1024 * 1024
MAX_ARCHIVE_TOTAL_SIZE = 100 * 1024 * 1024
MAX_ARCHIVE_RATIO = 1000
SIGNATURE_FILE = Path(__file__).with_name("signatures.json")

SCRIPT_EXTENSIONS = {
    ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".hta",
}
PE_EXTENSIONS = {".exe", ".dll", ".scr", ".sys", ".com", ".ocx", ".cpl"}
ARCHIVE_EXTENSIONS = {
    ".zip", ".jar", ".apk", ".docx", ".docm", ".xlsx", ".xlsm",
    ".pptx", ".pptm", ".odt", ".ods", ".epub",
}
# Chaque marqueur : (textes littéraux obligatoires, regex de confirmation ou None).
# La recherche littérale est bien plus rapide qu'une regex insensible à la casse.
# Ces motifs s'appliquent à un contenu déjà passé en minuscules.
SCRIPT_MARKERS = (
    ((b"-enc",), re.compile(rb"-enc(?:odedcommand)?\b")),
    ((b"frombase64string",), None),
    ((b"invoke-expression", b"iex"), re.compile(rb"\binvoke-expression\b|\biex\b")),
    ((b"wscript.shell",), None),
    ((b"downloadstring",), None),
    ((b"createobject",), None),
)
# Taille de la fin de fichier où se trouve obligatoirement l'index d'un ZIP.
ZIP_TAIL_SIZE = 65 * 1024 + 22
ZIP_END_MARKER = b"PK\x05\x06"
SUSPICIOUS_PE_IMPORTS = (
    b"virtualallocex",
    b"writeprocessmemory",
    b"createremotethread",
    b"urldownloadtofile",
    b"winhttpopen",
    b"internetopen",
    b"shellexecute",
)
DOUBLE_EXTENSION = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt)\."
    r"(?:exe|scr|com|bat|cmd|ps1)$",
    re.IGNORECASE,
)
FINDING_METADATA = {
    "Signature locale": ("Signature SHA-256 locale", 100),
    "Test antivirus": ("Signature EICAR de test", 100),
    "Verdict AMSI": ("AMSI Windows", 100),
    "Blocage AMSI": ("AMSI Windows", 0),
    "AMSI indisponible": ("État du moteur AMSI", 0),
    "Extension dissimulée": ("Heuristique de nom", 70),
    "Script à vérifier": ("Heuristique de script", 60),
    "Exécutable à vérifier": ("Heuristique PE", 55),
    "Type de fichier incohérent": ("Heuristique de format", 45),
    "Archive partiellement analysée": ("Couverture d'analyse", 0),
    "Fichier modifié pendant l'analyse": ("Intégrité du scan", 0),
    "Fichier non analysé": ("Accès au fichier", 0),
    "Règle locale": ("Règles locales", 0),
    "Structure PE suspecte": ("Analyse structurelle PE", 50),
    "Raccourci suspect": ("Heuristique de raccourci", 75),
    "Macro Office": ("Analyse de documents", 40),
    "Nom trompeur": ("Heuristique de nom", 80),
    "Exécutable déguisé": ("Analyse de format", 80),
    "Lancement automatique": ("Heuristique de support", 50),
    "PDF actif": ("Analyse de documents", 50),
    "Charge encodée": ("Déobfuscation", 85),
    "Code obscurci": ("Déobfuscation", 55),
    "Envoi de données": ("Analyse de comportement probable", 55),
    "Vol de mots de passe": ("Analyse de comportement probable", 80),
    "Enregistreur de frappe": ("Analyse de comportement probable", 50),
    "Note de rançon": ("Anti-rançongiciel", 80),
}


@dataclass(frozen=True)
class Finding:
    path: str
    category: str
    severity: str
    reason: str
    sha256: str
    layer: str = "Heuristique"
    score: int = 0

    def __post_init__(self) -> None:
        layer, score = FINDING_METADATA.get(
            self.category, ("Heuristique", 0)
        )
        if self.layer == "Heuristique":
            object.__setattr__(self, "layer", layer)
        if self.score == 0:
            object.__setattr__(self, "score", score)


@dataclass(frozen=True)
class ScanProgress:
    scanned: int
    findings: int
    errors: int
    archive_members: int
    cache_hits: int
    current_path: str


@dataclass(frozen=True)
class ScanResult:
    root: str
    scanned: int
    findings: tuple[Finding, ...]
    errors: int
    cancelled: bool
    archive_members: int
    cache_hits: int
    elapsed_seconds: float
    cache_error: str | None


@dataclass(frozen=True)
class _ContentScan:
    sha256: str
    eicar_found: bool
    sample: bytes
    size: int
    may_be_zip: bool = False


@dataclass(frozen=True)
class _FileScan:
    findings: tuple[Finding, ...]
    errors: int
    archive_members: int
    cache_hit: bool = False


class ScanLimitExceeded(Exception):
    pass


class ScanCancelled(Exception):
    pass


def load_signatures(
    signature_file: str | os.PathLike[str] | None = None,
) -> frozenset[str]:
    """Load a user-maintained SHA-256 denylist from a JSON file."""
    path = Path(signature_file) if signature_file is not None else SIGNATURE_FILE
    if not path.exists():
        return frozenset()

    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(
            f"Impossible de lire la base de signatures {path}: {error}"
        ) from error

    if not isinstance(document, dict) or not isinstance(document.get("sha256"), list):
        raise ValueError("La base de signatures doit contenir une liste « sha256 ».")

    hashes: set[str] = set()
    for entry in document["sha256"]:
        if not isinstance(entry, str) or re.fullmatch(r"[a-fA-F0-9]{64}", entry) is None:
            raise ValueError(
                "Chaque signature doit être une empreinte SHA-256 de 64 caractères hexadécimaux."
            )
        hashes.add(entry.lower())
    return frozenset(hashes)


def _check_scan_control(
    pause_event: threading.Event | None,
    cancel_event: threading.Event | None,
) -> None:
    while pause_event is not None and pause_event.is_set():
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled()
        time.sleep(0.1)
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelled()


def _is_excluded(path: Path, exclusions: tuple[Path, ...]) -> bool:
    if not exclusions:
        return False
    return any(path == excluded or excluded in path.parents for excluded in exclusions)


def _iter_files(
    root: Path,
    exclusions: tuple[Path, ...] = (),
) -> Iterator[Path | None]:
    directories = [root]
    while directories:
        current = directories.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            child = Path(entry.path)
                            if not _is_excluded(child, exclusions):
                                directories.append(child)
                        elif entry.is_file(follow_symlinks=False):
                            path = Path(entry.path)
                            if not _is_excluded(path, exclusions):
                                yield path
                    except OSError:
                        yield None
        except OSError:
            yield None


def _iter_targets(
    targets: tuple[Path, ...],
    exclusions: tuple[Path, ...],
) -> Iterator[Path | None]:
    seen: set[str] = set()
    for target in targets:
        if _is_excluded(target, exclusions):
            continue
        candidates: Iterable[Path | None]
        if target.is_file():
            candidates = (target,)
        else:
            candidates = _iter_files(target, exclusions)
        for path in candidates:
            if path is None:
                yield None
                continue
            if _is_excluded(path, exclusions):
                continue
            key = os.path.normcase(os.path.abspath(path))
            if key not in seen:
                seen.add(key)
                yield path


def _scan_stream(
    stream: BinaryIO,
    sample_limit: int,
    max_bytes: int | None = None,
    pause_event: threading.Event | None = None,
    cancel_event: threading.Event | None = None,
) -> _ContentScan:
    digest = hashlib.sha256()
    sample = bytearray()
    overlap = b""
    eicar_found = False
    size = 0
    tail = b""

    while True:
        _check_scan_control(pause_event, cancel_event)
        read_size = CHUNK_SIZE
        if max_bytes is not None:
            read_size = min(read_size, max_bytes - size + 1)
        chunk = stream.read(read_size)
        if not chunk:
            break
        if max_bytes is not None and size + len(chunk) > max_bytes:
            raise ScanLimitExceeded("Le membre dépasse la limite de lecture.")

        if size == 0 and sample_limit == GENERIC_SAMPLE and chunk.startswith(b"MZ"):
            sample_limit = MAX_PE_SAMPLE
        digest.update(chunk)
        size += len(chunk)
        if len(chunk) >= ZIP_TAIL_SIZE or not tail:
            tail = chunk
        else:
            tail = tail[-ZIP_TAIL_SIZE:] + chunk
        if not eicar_found:
            boundary = overlap + chunk[: len(EICAR_TEST_PATTERN) - 1]
            eicar_found = (
                EICAR_TEST_PATTERN in chunk
                or EICAR_TEST_PATTERN in boundary
            )
            tail_size = len(EICAR_TEST_PATTERN) - 1
            if len(chunk) >= tail_size:
                overlap = chunk[-tail_size:]
            else:
                overlap = (overlap + chunk)[-tail_size:]

        if len(sample) < sample_limit:
            sample.extend(chunk[: sample_limit - len(sample)])

    return _ContentScan(
        digest.hexdigest(),
        eicar_found,
        bytes(sample),
        size,
        tail.find(ZIP_END_MARKER, max(0, len(tail) - ZIP_TAIL_SIZE)) >= 0,
    )


def is_archive_member(path: str) -> bool:
    """« archive.zip!membre » ; un vrai fichier dont le nom contient ! n'en est pas un."""
    return "!" in path and not os.path.isfile(path)


def _sample_limit(path: str) -> int:
    suffix = Path(path).suffix.lower()
    if suffix in SCRIPT_EXTENSIONS:
        return MAX_SCRIPT_SAMPLE
    if suffix in PE_EXTENSIONS:
        return MAX_PE_SAMPLE
    return GENERIC_SAMPLE


def _needs_fresh_amsi_scan(path: Path, scan_archives: bool) -> bool:
    suffix = path.suffix.lower()
    return suffix in SCRIPT_EXTENSIONS or (
        scan_archives and suffix in ARCHIVE_EXTENSIONS
    )


def _has_marker(
    lowered: bytes,
    literals: tuple[bytes, ...],
    pattern: re.Pattern[bytes] | None,
) -> bool:
    positions = [index for index in map(lowered.find, literals) if index >= 0]
    if not positions:
        return False
    return pattern is None or pattern.search(lowered, min(positions)) is not None


def _evaluate_content(
    path: str,
    content: _ContentScan,
    signatures: frozenset[str],
    rules: tuple[LocalRule, ...] = (),
) -> list[Finding]:
    findings: list[Finding] = []
    if content.sha256 in signatures:
        findings.append(
            Finding(
                path,
                "Signature locale",
                "Critique",
                "L'empreinte SHA-256 correspond à une signature ajoutée localement.",
                content.sha256,
            )
        )
    if content.eicar_found:
        findings.append(
            Finding(
                path,
                "Test antivirus",
                "Critique",
                "Fichier de test EICAR détecté (inoffensif, ce n'est pas un virus).",
                content.sha256,
            )
        )

    member = path.split("!", 1)[-1] if is_archive_member(path) else path
    filename = Path(member).name
    if DOUBLE_EXTENSION.search(filename):
        findings.append(
            Finding(
                path,
                "Extension dissimulée",
                "Élevée",
                "Le nom associe une extension de document ou d'image à une extension exécutable.",
                content.sha256,
            )
        )

    suffix = Path(filename).suffix.lower()
    lowered = content.sample.lower()
    if suffix in SCRIPT_EXTENSIONS:
        marker_count = sum(
            _has_marker(lowered, literals, pattern)
            for literals, pattern in SCRIPT_MARKERS
        )
        if marker_count >= 2:
            findings.append(
                Finding(
                    path,
                    "Script à vérifier",
                    "Élevée",
                    "Plusieurs marqueurs d'obfuscation, de téléchargement ou d'exécution dynamique sont présents.",
                    content.sha256,
                )
            )

    if suffix == ".lnk" and suspicious_shortcut(content.sample):
        findings.append(
            Finding(path, "Raccourci suspect", "Élevée",
                    "Le raccourci lance un interpréteur avec des arguments de téléchargement ou masqués.",
                    content.sha256)
        )
    if Path(filename).name.lower() == "vbaproject.bin":
        findings.append(
            Finding(path, "Macro Office", "Moyenne",
                    "Le document contient des macros VBA : à n'activer que si la source est sûre.",
                    content.sha256)
        )

    if content.sample.startswith(b"MZ") and len(content.sample) >= 64:
        pe_offset = int.from_bytes(content.sample[0x3C:0x40], "little")
        is_pe = (
            pe_offset + 4 <= len(content.sample)
            and content.sample[pe_offset : pe_offset + 4] == b"PE\x00\x00"
        )
        if is_pe:
            anomalies = pe_anomalies(content.sample, pe_offset)
            if anomalies:
                findings.append(
                    Finding(path, "Structure PE suspecte", "Moyenne",
                            "Indices (aussi présents dans des logiciels légitimes) : "
                            + " ; ".join(anomalies[:3]) + ".",
                            content.sha256)
                )
            if suffix not in PE_EXTENSIONS:
                findings.append(
                    Finding(
                        path,
                        "Type de fichier incohérent",
                        "Moyenne",
                        "Le contenu est un exécutable PE Windows, contrairement à son extension.",
                        content.sha256,
                    )
                )
            import_count = sum(
                marker in lowered for marker in SUSPICIOUS_PE_IMPORTS
            )
            if import_count >= 3:
                findings.append(
                    Finding(
                        path,
                        "Exécutable à vérifier",
                        "Moyenne",
                        "Modèle PE avec plusieurs imports utilisés dans le téléchargement ou l'injection de processus.",
                        content.sha256,
                    )
                )
        elif suffix not in PE_EXTENSIONS:
            findings.append(
                Finding(
                    path,
                    "Type de fichier incohérent",
                    "Moyenne",
                    "Le contenu commence par la signature MZ d'un exécutable Windows, contrairement à son extension.",
                    content.sha256,
                )
            )
    for category, severity, reason in extra_threats(filename, content.sample, lowered):
        findings.append(Finding(path, category, severity, reason, content.sha256))
    for match in match_local_rules(lowered, suffix, rules, lowered=True):
        findings.append(
            Finding(
            path,
            "Règle locale",
            match.severity,
            match.reason,
            content.sha256,
            layer="Règles locales",
            score=match.score,
            )
        )
    return findings


def _inspect_with_amsi(
    path: str,
    content: _ContentScan,
    enabled: bool,
) -> tuple[list[Finding], int]:
    if (
        not enabled
        or not content.sample
        or Path(path.split("!", 1)[-1] if is_archive_member(path) else path).suffix.lower()
        not in SCRIPT_EXTENSIONS
    ):
        return [], 0
    try:
        with AmsiSession() as session:
            verdict = session.scan(content.sample, path)
    except AmsiError as error:
        return [
            Finding(
                path,
                "AMSI indisponible",
                "Information",
                f"Le contenu n'a pas pu être vérifié par AMSI : {error}",
                content.sha256,
            )
        ], 1

    if verdict == "malware":
        return [
            Finding(
                path,
                "Verdict AMSI",
                "Critique",
                "Le fournisseur antimalware Windows a classé le contenu comme malveillant.",
                content.sha256,
            )
        ], 0
    if verdict == "blocked":
        return [
            Finding(
                path,
                "Blocage AMSI",
                "Information",
                "Le fournisseur Windows a bloqué le contenu selon une stratégie locale.",
                content.sha256,
            )
        ], 0
    return [], 0


def _archive_warning(path: str, message: str, digest: str) -> Finding:
    return Finding(
        path,
        "Archive partiellement analysée",
        "Information",
        message,
        digest,
    )


def _inspect_archive(
    path: Path,
    archive_hash: str,
    signatures: frozenset[str],
    rules: tuple[LocalRule, ...],
    scan_amsi: bool,
    pause_event: threading.Event | None,
    cancel_event: threading.Event | None,
) -> tuple[list[Finding], int, int]:
    findings: list[Finding] = []
    errors = 0
    scanned_members = 0
    declared_total = 0
    archive_label = str(path)

    try:
        archive_size = path.stat().st_size
    except OSError:
        return [
            _archive_warning(
                archive_label,
                "La taille de l'archive n'a pas pu être vérifiée.",
                archive_hash,
            )
        ], 1, 0
    if archive_size > MAX_ARCHIVE_FILE_SIZE:
        return [
            _archive_warning(
                archive_label,
                f"Archive ignorée car elle dépasse la limite de {MAX_ARCHIVE_FILE_SIZE // (1024 * 1024)} Mio.",
                archive_hash,
            )
        ], 0, 0

    try:
        with zipfile.ZipFile(path) as archive:
            for index, info in enumerate(archive.infolist()):
                _check_scan_control(pause_event, cancel_event)
                if index >= MAX_ARCHIVE_MEMBERS:
                    findings.append(
                        _archive_warning(
                            archive_label,
                            f"Limite de {MAX_ARCHIVE_MEMBERS} fichiers dans l'archive atteinte.",
                            archive_hash,
                        )
                    )
                    break
                if info.is_dir():
                    continue
                if info.flag_bits & 0x1:
                    errors += 1
                    findings.append(
                        _archive_warning(
                            archive_label + "!" + info.filename,
                            "Membre chiffré ignoré : son contenu ne peut pas être vérifié.",
                            archive_hash,
                        )
                    )
                    continue
                if info.file_size > MAX_ARCHIVE_MEMBER_SIZE:
                    findings.append(
                        _archive_warning(
                            archive_label + "!" + info.filename,
                            f"Membre ignoré car il dépasse la limite de {MAX_ARCHIVE_MEMBER_SIZE // (1024 * 1024)} Mio.",
                            archive_hash,
                        )
                    )
                    continue
                if (
                    info.file_size > 1024 * 1024
                    and info.compress_size > 0
                    and info.file_size / info.compress_size > MAX_ARCHIVE_RATIO
                ):
                    findings.append(
                        _archive_warning(
                            archive_label + "!" + info.filename,
                            "Membre ignoré car son ratio de compression dépasse la limite de sécurité.",
                            archive_hash,
                        )
                    )
                    continue
                remaining = MAX_ARCHIVE_TOTAL_SIZE - declared_total
                if info.file_size > remaining:
                    findings.append(
                        _archive_warning(
                            archive_label,
                            f"Limite totale de {MAX_ARCHIVE_TOTAL_SIZE // (1024 * 1024)} Mio décompressés atteinte.",
                            archive_hash,
                        )
                    )
                    break

                member_path = archive_label + "!" + info.filename
                try:
                    with archive.open(info, "r") as member:
                        content = _scan_stream(
                            member,
                            _sample_limit(info.filename),
                            max_bytes=min(MAX_ARCHIVE_MEMBER_SIZE, remaining),
                            pause_event=pause_event,
                            cancel_event=cancel_event,
                        )
                    declared_total += content.size
                    scanned_members += 1
                    findings.extend(
                        _evaluate_content(member_path, content, signatures, rules)
                    )
                    amsi_findings, amsi_errors = _inspect_with_amsi(
                        member_path, content, scan_amsi
                    )
                    findings.extend(amsi_findings)
                    errors += amsi_errors
                except ScanLimitExceeded:
                    errors += 1
                    findings.append(
                        _archive_warning(
                            member_path,
                            "Le contenu décompressé dépasse la limite de sécurité; le reste de l'archive n'a pas été analysé.",
                            archive_hash,
                        )
                    )
                    break
                except (
                    OSError,
                    RuntimeError,
                    NotImplementedError,
                    EOFError,
                    zipfile.BadZipFile,
                    lzma.LZMAError,
                    zlib.error,
                ):
                    errors += 1
                    findings.append(
                        _archive_warning(
                            member_path,
                            "Membre illisible ou dépassant la limite de lecture; son contenu n'a pas été vérifié.",
                            archive_hash,
                        )
                    )
    except (
        OSError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        NotImplementedError,
        EOFError,
        lzma.LZMAError,
        zlib.error,
    ):
        errors += 1
        findings.append(
            _archive_warning(
                archive_label,
                "L'archive est endommagée ou n'a pas pu être ouverte.",
                archive_hash,
            )
        )

    return findings, errors, scanned_members


def _stat_version(metadata: os.stat_result) -> tuple[int, int, int]:
    modified_ns = getattr(
        metadata, "st_mtime_ns", int(metadata.st_mtime * 1_000_000_000)
    )
    return metadata.st_size, modified_ns, getattr(metadata, "st_ino", 0)


def _file_version(path: Path) -> tuple[int, int, int]:
    metadata = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(metadata.st_mode):
        raise OSError(f"Le fichier a changé de type pendant l'analyse : {path}")
    return _stat_version(metadata)


def _cached_result(
    path: Path,
    scan_archives: bool,
    scan_amsi: bool,
    cache: ScanCache,
    cache_profile: str,
) -> _FileScan | None:
    """Résultat déjà connu pour un fichier inchangé, sans passer par un thread."""
    if scan_amsi and _needs_fresh_amsi_scan(path, scan_archives):
        return None
    cached = cache.get(path, *_file_version(path), cache_profile)
    if cached is None:
        return None
    findings, members = cached
    return _FileScan(
        tuple(Finding(**finding) for finding in findings),
        0,
        members,
        cache_hit=True,
    )


def _inspect_file(
    path: Path,
    signatures: frozenset[str],
    rules: tuple[LocalRule, ...],
    scan_archives: bool,
    scan_amsi: bool,
    pause_event: threading.Event | None,
    cancel_event: threading.Event | None,
    cache: ScanCache | None,
    cache_profile: str,
) -> _FileScan:
    _check_scan_control(pause_event, cancel_event)
    initial_version = _file_version(path)
    cache_allowed = cache is not None and not (
        scan_amsi and _needs_fresh_amsi_scan(path, scan_archives)
    )

    with path.open("rb") as file:
        content = _scan_stream(
            file,
            _sample_limit(str(path)),
            pause_event=pause_event,
            cancel_event=cancel_event,
        )

    findings = _evaluate_content(str(path), content, signatures, rules)
    amsi_findings, errors = _inspect_with_amsi(str(path), content, scan_amsi)
    findings.extend(amsi_findings)
    archive_members = 0

    if scan_archives:
        try:
            if content.size > MAX_ARCHIVE_FILE_SIZE:
                if path.suffix.lower() in ARCHIVE_EXTENSIONS:
                    findings.append(
                        _archive_warning(
                            str(path),
                            f"Archive non ouverte : limite de {MAX_ARCHIVE_FILE_SIZE // (1024 * 1024)} Mio dépassée.",
                            content.sha256,
                        )
                    )
            elif content.may_be_zip and zipfile.is_zipfile(path):
                archive_findings, archive_errors, archive_members = _inspect_archive(
                    path,
                    content.sha256,
                    signatures,
                    rules,
                    scan_amsi,
                    pause_event,
                    cancel_event,
                )
                findings.extend(archive_findings)
                errors += archive_errors
        except OSError:
            errors += 1

    try:
        final_version = _stat_version(os.stat(path, follow_symlinks=False))
    except OSError:
        final_version = None
    if final_version != initial_version:
        errors += 1
        findings.append(
            Finding(
                str(path),
                "Fichier modifié pendant l'analyse",
                "Information",
                "Le fichier a changé pendant sa lecture; le résultat peut être incomplet et n'a pas été mis en cache.",
                content.sha256,
            )
        )
    elif cache_allowed and cache is not None and errors == 0:
        cache.put(
            path,
            initial_version[0],
            initial_version[1],
            initial_version[2],
            cache_profile,
            [asdict(finding) for finding in findings],
            archive_members,
        )

    return _FileScan(tuple(findings), errors, archive_members)


def _resolve_targets(paths: Iterable[str | os.PathLike[str]]) -> tuple[Path, ...]:
    targets: list[Path] = []
    seen: set[str] = set()
    for raw_path in paths:
        target = Path(raw_path).expanduser().resolve(strict=True)
        if not target.is_file() and not target.is_dir():
            raise ValueError(f"Le chemin n'est ni un fichier ni un dossier : {target}")
        key = os.path.normcase(os.path.abspath(target))
        if key not in seen:
            seen.add(key)
            targets.append(target)
    if not targets:
        raise ValueError("Aucun chemin à analyser n'a été fourni.")
    return tuple(targets)


def scan_paths(
    paths: Iterable[str | os.PathLike[str]],
    progress_callback: Callable[[ScanProgress], None] | None = None,
    cancel_event: threading.Event | None = None,
    pause_event: threading.Event | None = None,
    workers: int | None = None,
    scan_archives: bool = True,
    scan_amsi: bool = False,
    use_cache: bool = True,
    signature_file: str | os.PathLike[str] | None = None,
    exclusions: Iterable[str | os.PathLike[str]] = (),
    rules_file: str | os.PathLike[str] | None = None,
) -> ScanResult:
    """Scan selected files or folders with bounded parallel I/O."""
    roots = _resolve_targets(paths)
    excluded_paths = tuple(
        Path(path).expanduser().resolve(strict=False) for path in exclusions
    )
    signatures = load_signatures(signature_file)
    rules = load_local_rules(rules_file)
    cancel_event = cancel_event or threading.Event()
    cache: ScanCache | None = None
    cache_error: str | None = None
    if use_cache:
        try:
            cache = ScanCache()
        except (OSError, sqlite3.Error) as error:
            cache_error = str(error)

    cache_profile = hashlib.sha256(
        json.dumps(
            {
                "version": 5,
                "signatures": sorted(signatures),
                "rules": [
                    {
                        "id": rule.identifier,
                        "name": rule.name,
                        "extensions": rule.extensions,
                        "all_of": [term.hex() for term in rule.all_of],
                        "any_of": [term.hex() for term in rule.any_of],
                        "severity": rule.severity,
                        "score": rule.score,
                    }
                    for rule in rules
                ],
                "archives": scan_archives,
                "amsi": scan_amsi,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    if workers is not None and (
        isinstance(workers, bool)
        or not isinstance(workers, int)
        or not 1 <= workers <= MAX_WORKERS
    ):
        raise ValueError(
            f"Le nombre de workers doit être un entier entre 1 et {MAX_WORKERS}."
        )
    worker_count = (
        workers
        if workers is not None
        else min(4, max(1, os.cpu_count() or 1))
    )
    pending_limit = worker_count * 3
    files = iter(_iter_targets(roots, excluded_paths))
    pending: dict[Future[_FileScan], Path] = {}
    findings: list[Finding] = []
    scanned = 0
    errors = 0
    archive_members = 0
    cache_hits = 0
    exhausted = False
    started = time.perf_counter()
    root_label = " ; ".join(str(root) for root in roots)
    last_progress_at = started
    last_progress_scanned = -1
    if progress_callback is not None:
        progress_callback(ScanProgress(0, 0, 0, 0, 0, root_label))

    def report(path: Path) -> None:
        nonlocal last_progress_at, last_progress_scanned
        if progress_callback is None:
            return
        now = time.perf_counter()
        if (
            last_progress_scanned < 0
            or scanned % PROGRESS_INTERVAL == 0
            or now - last_progress_at >= 0.5
        ):
            progress_callback(
                ScanProgress(
                    scanned,
                    len(findings),
                    errors,
                    archive_members,
                    cache_hits,
                    str(path),
                )
            )
            last_progress_at = now
            last_progress_scanned = scanned

    def collect(path: Path, outcome: Callable[[], _FileScan]) -> None:
        nonlocal scanned, errors, archive_members, cache_hits
        try:
            result = outcome()
            findings.extend(result.findings)
            errors += result.errors
            archive_members += result.archive_members
            cache_hits += int(result.cache_hit)
            scanned += 1
        except ScanCancelled:
            return
        except OSError as error:
            errors += 1
            scanned += 1
            findings.append(
                Finding(
                    str(path),
                    "Fichier non analysé",
                    "Information",
                    f"Lecture impossible : {error}",
                    "",
                )
            )
        report(path)

    def paused() -> bool:
        return pause_event is not None and pause_event.is_set()

    try:
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            while pending or not exhausted:
                while paused() and not cancel_event.is_set():
                    time.sleep(0.1)

                while (
                    not exhausted
                    and not cancel_event.is_set()
                    and not paused()
                    and len(pending) < pending_limit
                ):
                    try:
                        path = next(files)
                    except StopIteration:
                        exhausted = True
                        break
                    if path is None:
                        errors += 1
                        continue
                    if cache is not None:
                        try:
                            cached = _cached_result(
                                path, scan_archives, scan_amsi, cache, cache_profile
                            )
                        except OSError:
                            cached = None  # l'erreur sera signalée par le worker
                        if cached is not None:
                            collect(path, lambda: cached)
                            continue
                    pending[
                        executor.submit(
                            _inspect_file,
                            path,
                            signatures,
                            rules,
                            scan_archives,
                            scan_amsi,
                            pause_event,
                            cancel_event,
                            cache,
                            cache_profile,
                        )
                    ] = path

                if not pending:
                    if exhausted or cancel_event.is_set():
                        break
                    continue

                completed, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in completed:
                    collect(pending.pop(future), future.result)
    finally:
        if cache is not None:
            cache.close()

    findings.sort(key=lambda finding: (finding.path.casefold(), finding.category))
    if progress_callback is not None:
        progress_callback(
            ScanProgress(
                scanned,
                len(findings),
                errors,
                archive_members,
                cache_hits,
                "Analyse interrompue" if cancel_event.is_set() else "Analyse terminée",
            )
        )
    if cache is not None and cache.failure is not None:
        cache_error = cache.failure
    return ScanResult(
        root_label,
        scanned,
        tuple(findings),
        errors,
        cancel_event.is_set(),
        archive_members,
        cache_hits,
        time.perf_counter() - started,
        cache_error,
    )


def scan_directory(
    directory: str | os.PathLike[str],
    progress_callback: Callable[[ScanProgress], None] | None = None,
    cancel_event: threading.Event | None = None,
    workers: int | None = None,
    scan_archives: bool = True,
    signature_file: str | os.PathLike[str] | None = None,
    rules_file: str | os.PathLike[str] | None = None,
) -> ScanResult:
    """Compatibility wrapper for scanning one directory."""
    target = Path(directory)
    if not target.is_dir():
        raise NotADirectoryError(os.fspath(directory))
    return scan_paths(
        [target],
        progress_callback=progress_callback,
        cancel_event=cancel_event,
        workers=workers,
        scan_archives=scan_archives,
        signature_file=signature_file,
        rules_file=rules_file,
    )


def quick_scan_targets() -> tuple[Path, ...]:
    home = Path.home()
    candidates = [
        home / "Downloads",
        home / "Desktop",
        home / "Documents",
        Path(os.environ.get("TEMP", home / "AppData" / "Local" / "Temp")),
        Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
        / "Startup",
    ]
    targets: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        if candidate.is_dir():
            resolved = candidate.resolve()
            key = os.path.normcase(os.path.abspath(resolved))
            if key not in seen:
                seen.add(key)
                targets.append(resolved)
    return tuple(targets)
