"""Inspecteur de fichier : type, entropie, en-têtes PE, chaînes intéressantes."""

from __future__ import annotations

import math
import os
import re
import struct
from collections import Counter
from pathlib import Path

MAX_READ = 64 * 1024 * 1024
MAGIC = (
    (b"MZ", "exécutable Windows (PE)"), (b"\x7fELF", "exécutable Linux (ELF)"),
    (b"PK\x03\x04", "archive ZIP / Office / JAR"), (b"%PDF", "document PDF"),
    (b"\x89PNG", "image PNG"), (b"\xff\xd8\xff", "image JPEG"), (b"GIF8", "image GIF"),
    (b"Rar!", "archive RAR"), (b"7z\xbc\xaf", "archive 7-Zip"), (b"\xd0\xcf\x11\xe0", "ancien document Office (OLE)"),
    (b"#!", "script avec shebang"), (b"<?xml", "document XML"), (b"<html", "page HTML"),
)
SUSPICIOUS_IMPORTS = {
    "VirtualAllocEx": "allocation mémoire dans un autre processus", "WriteProcessMemory": "écriture dans un autre processus",
    "CreateRemoteThread": "thread distant (injection possible)", "SetWindowsHookEx": "crochet clavier/souris",
    "URLDownloadToFile": "téléchargement de fichier", "WinExec": "lancement de commande",
    "IsDebuggerPresent": "détection de débogueur", "AdjustTokenPrivileges": "changement de privilèges",
    "CryptEncrypt": "chiffrement (rançongiciel possible)", "RegSetValue": "écriture registre",
}
STRING_HINTS = (
    (re.compile(rb"https?://[\w./:%?=&#@~+-]{6,100}"), "URL"),
    (re.compile(rb"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "adresse IP"),
    (re.compile(rb"(?i)powershell(?:\.exe)?\s+-\w+"), "commande PowerShell"),
    (re.compile(rb"(?i)cmd(?:\.exe)?\s+/c"), "commande cmd"),
    (re.compile(rb"(?i)HKEY_[A-Z_]+\\[\w\\ ]{4,80}"), "clé de registre"),
    (re.compile(rb"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----"), "clé privée"),
)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def identify(head: bytes) -> str:
    lowered = head[:64].lower()
    for magic, name in MAGIC:
        if head.startswith(magic) or (magic in (b"<?xml", b"<html") and lowered.lstrip().startswith(magic)):
            return name
    return "type inconnu" if any(b > 127 or (b < 9) for b in head[:512]) else "texte brut"


def pe_summary(data: bytes) -> dict | None:
    """Lecture prudente des en-têtes PE (aucune exécution)."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    try:
        offset = struct.unpack_from("<I", data, 0x3C)[0]
        if offset + 24 > len(data) or data[offset:offset + 4] != b"PE\0\0":
            return {"valide": False}
        machine, sections, stamp, _, _, optional_size, characteristics = struct.unpack_from("<HHIIIHH", data, offset + 4)
        info = {
            "valide": True, "machine": {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64"}.get(machine, hex(machine)),
            "sections": sections, "horodatage": stamp, "dll": bool(characteristics & 0x2000),
            "signature_presente": False, "sections_detail": [],
        }
        optional = offset + 24
        magic = struct.unpack_from("<H", data, optional)[0] if optional + 2 <= len(data) else 0
        directory_base = optional + (112 if magic == 0x20B else 96)
        if directory_base + 8 * 5 <= len(data):
            security_rva, security_size = struct.unpack_from("<II", data, directory_base + 8 * 4)
            info["signature_presente"] = security_size > 0
        table = optional + optional_size
        for index in range(min(sections, 96)):
            position = table + index * 40
            if position + 40 > len(data):
                break
            name = data[position:position + 8].rstrip(b"\0").decode("latin-1", "replace")
            raw_size, raw_pointer = struct.unpack_from("<II", data, position + 16)
            chunk = data[raw_pointer:raw_pointer + min(raw_size, 8 * 1024 * 1024)]
            flags = struct.unpack_from("<I", data, position + 36)[0]
            info["sections_detail"].append({
                "nom": name, "taille": raw_size, "entropie": round(entropy(chunk), 2),
                "executable": bool(flags & 0x20000000), "ecriture": bool(flags & 0x80000000)})
        return info
    except struct.error:
        return {"valide": False}


def interesting_strings(data: bytes, limit: int = 40) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    seen: set[bytes] = set()
    for pattern, label in STRING_HINTS:
        for match in pattern.finditer(data):
            value = match.group(0)
            if value in seen:
                continue
            seen.add(value)
            found.append((label, value.decode("latin-1")[:120]))
            if len(found) >= limit:
                return found
    return found


def inspect(path: str | os.PathLike[str]) -> dict:
    target = Path(path)
    info = target.stat()
    with open(target, "rb") as handle:
        data = handle.read(MAX_READ)
    report: dict = {
        "chemin": str(target), "taille": info.st_size, "type": identify(data[:512]),
        "entropie": round(entropy(data[:4 * 1024 * 1024]), 2), "tronque": info.st_size > MAX_READ,
        "pe": pe_summary(data), "chaines": interesting_strings(data[:8 * 1024 * 1024]),
        "imports_suspects": [f"{name} : {meaning}" for name, meaning in SUSPICIOUS_IMPORTS.items() if name.encode() in data],
        "remarques": [],
    }
    notes = report["remarques"]
    if report["entropie"] > 7.2:
        notes.append("entropie très élevée : contenu compressé, chiffré ou packé")
    pe = report["pe"]
    if pe and pe.get("valide"):
        if not pe["signature_presente"]:
            notes.append("exécutable sans signature numérique")
        for section in pe["sections_detail"]:
            if section["executable"] and section["ecriture"]:
                notes.append(f"section {section['nom']} à la fois exécutable et modifiable (typique du code auto-modifiable)")
            if section["entropie"] > 7.4 and section["taille"] > 4096:
                notes.append(f"section {section['nom']} très compressée/chiffrée (entropie {section['entropie']})")
    if report["type"].startswith("exécutable") and target.suffix.lower() in (".txt", ".pdf", ".jpg", ".png", ".doc", ".docx"):
        notes.append("extension trompeuse : c'est un exécutable déguisé")
    return report
