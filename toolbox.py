"""Outils complémentaires en lecture seule (sauf l'écriture de leurs propres fichiers)."""

from __future__ import annotations

import csv
import hashlib
import html
import json
import math
import os
import secrets
import shutil
import string
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Iterable

from scan_cache import default_data_directory
from scanner import load_signatures

MAX_FILES = 20_000


def _walk(root: Path) -> Iterable[Path]:
    for folder, _dirs, files in os.walk(root, followlinks=False):
        for name in files:
            path = Path(folder) / name
            if not path.is_symlink():
                yield path


def removable_drives() -> tuple[Path, ...]:
    if os.name != "nt":
        raise OSError("La détection des clés USB nécessite Windows.")
    import ctypes

    found = tuple(
        Path(f"{letter}:\\")
        for letter in string.ascii_uppercase
        if ctypes.windll.kernel32.GetDriveTypeW(f"{letter}:\\") == 2
        and os.path.isdir(f"{letter}:\\")
    )
    if not found:
        raise OSError("Aucune clé USB ou disque amovible détecté.")
    return found


def recent_files(roots: Iterable[Path], days: int = 7) -> tuple[Path, ...]:
    """Fichiers modifiés récemment, les plus récents d'abord."""
    limit = time.time() - days * 86400
    found: dict[str, tuple[float, Path]] = {}
    for root in roots:
        for path in _walk(root):
            try:
                modified = path.stat().st_mtime
            except OSError:
                continue
            if modified >= limit:
                found[os.path.normcase(str(path))] = (modified, path)
    ordered = sorted(found.values(), key=lambda item: item[0], reverse=True)
    return tuple(path for _time, path in ordered[:MAX_FILES])


def file_hashes(path: str | os.PathLike[str]) -> dict[str, str]:
    digests = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256")}
    with open(path, "rb") as file:
        while chunk := file.read(1024 * 1024):
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def check_hosts(path: str | os.PathLike[str] | None = None) -> list[str]:
    """Liste les redirections du fichier hosts (détournement possible)."""
    if path is None:
        if os.name == "nt":
            root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
            path = root / "System32/drivers/etc/hosts"
        else:
            path = "/etc/hosts"
    sensitive = ("microsoft", "windowsupdate", "defender", "bitdefender", "kaspersky",
                 "avast", "malwarebytes", "virustotal", "google", "paypal", "bank")
    local = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
    lines: list[str] = []
    for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        parts = raw.split("#", 1)[0].split()
        if len(parts) < 2:
            continue
        for name in parts[1:]:
            if name.lower() in local:
                continue
            flag = "SUSPECT" if any(s in name.lower() for s in sensitive) else "à vérifier"
            lines.append(f"[{flag}] {name} -> {parts[0]}")
    return lines or ["Aucune redirection trouvée dans le fichier hosts."]


def _run(command: list[str]) -> str:
    result = subprocess.run(
        command, capture_output=True, text=True, errors="replace", timeout=60,
        check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode:
        raise OSError(result.stderr.strip() or f"{command[0]} a échoué.")
    return result.stdout


def parse_netstat(output: str, names: dict[str, str]) -> list[str]:
    lines = [f"{'PROGRAMME':<28} {'PID':<7} {'ÉTAT':<12} ADRESSE DISTANTE"]
    for row in output.splitlines():
        parts = row.split()
        if len(parts) != 5 or parts[0] != "TCP":
            continue
        _proto, _local, remote, state, pid = parts
        if remote.startswith(("0.0.0.0", "[::]", "127.", "[::1]")):
            continue
        lines.append(f"{names.get(pid, '?')[:28]:<28} {pid:<7} {state[:12]:<12} {remote}")
    return lines if len(lines) > 1 else ["Aucune connexion TCP distante."]


def network_connections() -> list[str]:
    if os.name != "nt":
        raise OSError("La liste des connexions nécessite Windows.")
    tasks = _run(["tasklist.exe", "/FO", "CSV", "/NH"])
    names = {row[1]: row[0] for row in csv.reader(tasks.splitlines()) if len(row) > 1}
    return parse_netstat(_run(["netstat.exe", "-ano"]), names)


def security_status() -> list[str]:
    """État de Defender et du pare-feu Windows."""
    if os.name != "nt":
        raise OSError("L'état de sécurité nécessite Windows.")
    powershell = shutil.which("powershell.exe")
    if powershell is None:
        raise FileNotFoundError("PowerShell n'a pas été trouvé.")
    script = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
try { $s = Get-MpComputerStatus -ErrorAction Stop
  "Antivirus Defender actif     : $($s.AntivirusEnabled)"
  "Protection en temps réel     : $($s.RealTimeProtectionEnabled)"
  "Dernière mise à jour         : $($s.AntivirusSignatureLastUpdated)"
} catch { "Defender : état indisponible" }
try { Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { "Pare-feu $($_.Name) actif : $($_.Enabled)" }
} catch { "Pare-feu : état indisponible" }
"""
    return _run([powershell, "-NoProfile", "-NonInteractive", "-Command", script]).splitlines()


def _baseline_path(folder: Path) -> Path:
    key = hashlib.sha256(os.path.normcase(str(folder)).encode("utf-8")).hexdigest()[:24]
    return default_data_directory() / "baselines" / f"{key}.json"


def _snapshot(folder: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for path in _walk(folder):
        if len(result) >= MAX_FILES:
            raise ValueError(f"Dossier trop grand (plus de {MAX_FILES} fichiers).")
        try:
            result[str(path.relative_to(folder))] = file_hashes(path)["sha256"]
        except OSError:
            result[str(path.relative_to(folder))] = "illisible"
    return result


def create_baseline(folder: str | os.PathLike[str]) -> list[str]:
    root = Path(folder).resolve(strict=True)
    snapshot = _snapshot(root)
    target = _baseline_path(root)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(snapshot), encoding="utf-8")
    return [f"Empreinte de référence enregistrée : {len(snapshot)} fichiers.", str(root)]


def verify_baseline(folder: str | os.PathLike[str]) -> list[str]:
    root = Path(folder).resolve(strict=True)
    target = _baseline_path(root)
    if not target.is_file():
        raise ValueError("Aucune référence pour ce dossier : lance d'abord « baseline ».")
    old = json.loads(target.read_text(encoding="utf-8"))
    new = _snapshot(root)
    lines = [f"[+] ajouté    {name}" for name in sorted(new.keys() - old.keys())]
    lines += [f"[-] supprimé  {name}" for name in sorted(old.keys() - new.keys())]
    lines += [f"[~] modifié   {name}"
              for name in sorted(new.keys() & old.keys()) if new[name] != old[name]]
    return lines or [f"Aucun changement sur {len(new)} fichiers."]


def html_report(findings: Iterable, destination: str | os.PathLike[str]) -> None:
    rows = "".join(
        "<tr>" + "".join(
            f"<td>{html.escape(str(value))}</td>"
            for value in (f.severity, f.category, f.path, f.reason)
        ) + "</tr>"
        for f in findings
    )
    Path(destination).write_text(
        "<!doctype html><html lang='fr'><meta charset='utf-8'><title>Rapport Sentinelle</title>"
        "<style>body{background:#000;color:#eee;font-family:monospace}"
        "table{border-collapse:collapse}td,th{border:1px solid #666;padding:4px 8px}</style>"
        f"<h1>Rapport Sentinelle</h1><p>{datetime.now():%d/%m/%Y %H:%M}</p>"
        "<table><tr><th>Niveau</th><th>Catégorie</th><th>Fichier</th><th>Détail</th></tr>"
        f"{rows}</table></html>",
        encoding="utf-8",
    )


def generate_password(length: int = 20) -> str:
    """Mot de passe aléatoire sûr contenant les quatre familles de caractères."""
    if length < 8:
        raise ValueError("Longueur minimale : 8 caractères.")
    groups = (string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%&*-_=+?")
    alphabet = "".join(groups)
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in password) for group in groups):
            return password


def password_strength(password: str) -> list[str]:
    """Estimation locale ; le mot de passe n'est ni enregistré ni envoyé."""
    common = {"123456", "123456789", "password", "azerty", "azerty123", "qwerty",
              "motdepasse", "000000", "111111", "iloveyou", "soleil", "doudou"}
    pool = sum(size for test, size in (
        (str.islower, 26), (str.isupper, 26), (str.isdigit, 10),
        (lambda c: not c.isalnum(), 32),
    ) if any(test(c) for c in password))
    bits = len(password) * math.log2(pool) if pool else 0.0
    if password.lower() in common or len(password) < 8 or len(set(password)) < 5:
        verdict = "FAIBLE"
    elif bits < 60:
        verdict = "MOYEN"
    else:
        verdict = "CORRECT (s'il est unique et sans mot ou date personnelle)"
    return [f"Verdict    : {verdict}", f"Longueur   : {len(password)}",
            f"Estimation : {bits:.0f} bits au maximum"]


def _size(value: float) -> str:
    for unit in ("o", "Kio", "Mio", "Gio"):
        if value < 1024:
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} Tio"


def _sizes(folder: str | os.PathLike[str]) -> list[tuple[int, Path]]:
    result: list[tuple[int, Path]] = []
    for path in _walk(Path(folder).resolve(strict=True)):
        try:
            result.append((path.stat().st_size, path))
        except OSError:
            continue
        if len(result) > 200_000:
            raise ValueError("Dossier trop grand : choisis un sous-dossier.")
    return result


def biggest_files(folder: str | os.PathLike[str], count: int = 40) -> list[str]:
    ordered = sorted(_sizes(folder), key=lambda item: item[0], reverse=True)[:count]
    return [f"{_size(size):>12}  {path}" for size, path in ordered] or ["Dossier vide."]


def duplicate_files(folder: str | os.PathLike[str]) -> list[str]:
    """Fichiers au contenu identique (même taille puis même SHA-256). Ne supprime rien."""
    by_size: dict[int, list[Path]] = {}
    for size, path in _sizes(folder):
        if size:
            by_size.setdefault(size, []).append(path)
    lines: list[str] = []
    for size, paths in sorted(by_size.items(), reverse=True):
        if len(paths) < 2:
            continue
        by_hash: dict[str, list[Path]] = {}
        for path in paths:
            try:
                by_hash.setdefault(file_hashes(path)["sha256"], []).append(path)
            except OSError:
                continue
        for same in by_hash.values():
            if len(same) > 1:
                lines.append(f"== {len(same)} copies de {_size(size)}")
                lines.extend(f"   {path}" for path in same)
    return lines or ["Aucun doublon trouvé."]


def disk_usage() -> list[str]:
    if os.name == "nt":
        roots = [f"{c}:\\" for c in string.ascii_uppercase if os.path.isdir(f"{c}:\\")]
    else:
        roots = ["/"]
    lines = []
    for root in roots:
        try:
            usage = shutil.disk_usage(root)
        except OSError:
            continue
        filled = round(30 * usage.used / usage.total) if usage.total else 0
        lines.append(
            f"{root:<4} [{'█' * filled}{'░' * (30 - filled)}] "
            f"{_size(usage.free)} libres sur {_size(usage.total)}"
        )
    return lines


def listening_ports() -> list[str]:
    if os.name != "nt":
        raise OSError("La liste des ports nécessite Windows.")
    tasks = _run(["tasklist.exe", "/FO", "CSV", "/NH"])
    names = {row[1]: row[0] for row in csv.reader(tasks.splitlines()) if len(row) > 1}
    return parse_ports(_run(["netstat.exe", "-ano", "-p", "TCP"]), names)


def parse_ports(output: str, names: dict[str, str]) -> list[str]:
    lines = []
    for row in output.splitlines():
        parts = row.split()
        # Un port en écoute a une adresse distante nulle, quelle que soit la langue.
        if len(parts) == 5 and parts[0] == "TCP" and parts[2] in ("0.0.0.0:0", "[::]:0"):
            lines.append(f"{parts[1]:<24} {names.get(parts[4], '?')} (PID {parts[4]})")
    return lines or ["Aucun port TCP en écoute."]


def wifi_status() -> list[str]:
    if os.name != "nt":
        raise OSError("L'état Wi-Fi nécessite Windows.")
    return _run(["netsh.exe", "wlan", "show", "interfaces"]).splitlines()


def installed_updates() -> list[str]:
    if os.name != "nt":
        raise OSError("La liste des mises à jour nécessite Windows.")
    powershell = shutil.which("powershell.exe")
    if powershell is None:
        raise FileNotFoundError("PowerShell n'a pas été trouvé.")
    script = ("Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 30 | "
              "ForEach-Object { '{0,-12} {1:dd/MM/yyyy}  {2}' -f $_.HotFixID,$_.InstalledOn,$_.Description }")
    return _run([powershell, "-NoProfile", "-NonInteractive", "-Command", script]).splitlines()


def block_file(path: str | os.PathLike[str], current: str | os.PathLike[str]) -> tuple[Path, str]:
    """Ajoute l'empreinte d'un fichier à la base personnelle de signatures."""
    digest = file_hashes(path)["sha256"]
    target = default_data_directory() / "signatures.json"
    known = set(load_signatures(current))
    if target.exists():
        known |= load_signatures(target)
    known.add(digest)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps({"sha256": sorted(known)}), encoding="utf-8")
    os.replace(temporary, target)
    return target, digest
