"""Heuristiques statiques supplémentaires : structure PE, raccourcis, macros."""

from __future__ import annotations

import math
from collections import Counter

PACKER_SECTIONS = {b"upx0", b"upx1", b".aspack", b".themida", b".vmp0", b".vmp1", b".mpress1"}
ENTROPY_LIMIT = 7.2
ENTROPY_SAMPLE = 256 * 1024
_EXECUTE = 0x20000000
_WRITE = 0x80000000


def entropy(data: bytes) -> float:
    """Entropie de Shannon en bits par octet (8 = aspect aléatoire)."""
    if not data:
        return 0.0
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in Counter(data).values())


def pe_anomalies(sample: bytes, pe_offset: int) -> list[str]:
    reasons: list[str] = []
    count = int.from_bytes(sample[pe_offset + 6 : pe_offset + 8], "little")
    optional = int.from_bytes(sample[pe_offset + 20 : pe_offset + 22], "little")
    table = pe_offset + 24 + optional
    for index in range(min(count, 96)):
        header = sample[table + index * 40 : table + (index + 1) * 40]
        if len(header) < 40:
            break
        name = header[:8].rstrip(b"\0").lower()
        size = int.from_bytes(header[16:20], "little")
        start = int.from_bytes(header[20:24], "little")
        flags = int.from_bytes(header[36:40], "little")
        label = name.decode("ascii", "replace") or "?"
        if name in PACKER_SECTIONS:
            reasons.append(f"section d'un compresseur/protecteur ({label})")
        if flags & _EXECUTE and flags & _WRITE:
            reasons.append(f"section {label} à la fois modifiable et exécutable")
        if flags & _EXECUTE:
            data = sample[start : start + min(size, ENTROPY_SAMPLE)]
            if len(data) >= 4096 and entropy(data) > ENTROPY_LIMIT:
                reasons.append(f"code de la section {label} probablement chiffré ou compressé")
    return reasons


def suspicious_shortcut(sample: bytes) -> bool:
    """Raccourci .lnk qui lance un interpréteur avec des arguments cachés."""
    if not sample.startswith(b"L\0\0\0"):
        return False
    # Les chaînes d'un raccourci sont souvent en UTF-16 : on retire les zéros.
    text = sample.lower().replace(b"\0", b"")
    interpreters = (b"powershell", b"cmd.exe", b"mshta", b"wscript", b"rundll32")
    markers = (b"-enc", b"-w hidden", b"windowstyle hidden", b"http://", b"https://",
               b"downloadstring", b"frombase64string")
    return any(i in text for i in interpreters) and any(m in text for m in markers)
