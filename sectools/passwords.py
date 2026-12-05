"""Audit de mots de passe HORS LIGNE : force, motifs faibles, réutilisation.

Rien n'est envoyé nulle part et aucun compte n'est testé. Les mots de passe
ne servent qu'à les évaluer ; les doublons sont repérés par empreinte.
"""

from __future__ import annotations

import hashlib
import math
import re
import secrets
import string

COMMON = {
    "password", "123456", "123456789", "qwerty", "azerty", "motdepasse", "admin", "letmein",
    "welcome", "iloveyou", "monkey", "dragon", "football", "soleil", "doudou", "bonjour",
    "abc123", "111111", "000000", "password1", "azerty123", "123123", "marseille", "loulou",
    "chocolat", "azertyuiop", "qwertyuiop", "master", "login", "princess", "sunshine",
}
WALKS = ("azertyuiop", "qsdfghjklm", "wxcvbn", "qwertyuiop", "asdfghjkl", "zxcvbnm",
         "1234567890", "0123456789", "abcdefghij")
LEET = str.maketrans({"4": "a", "@": "a", "3": "e", "0": "o", "1": "l", "!": "i", "$": "s", "5": "s", "7": "t"})
GUESSES_PER_SECOND = 1e10  # attaque hors ligne sur GPU contre un hachage rapide


def pool_size(password: str) -> int:
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"\d", password):
        size += 10
    if re.search(r"[^\w\s]", password):
        size += 33
    if re.search(r"\s", password):
        size += 1
    if re.search(r"[^\x00-\x7f]", password):
        size += 60
    return size or 1


def raw_entropy(password: str) -> float:
    return len(password) * math.log2(pool_size(password))


def weaknesses(password: str) -> list[str]:
    problems: list[str] = []
    lowered = password.lower()
    normalized = lowered.translate(LEET)
    if len(password) < 12:
        problems.append("moins de 12 caractères")
    if lowered in COMMON or normalized in COMMON:
        problems.append("figure parmi les mots de passe les plus courants")
    elif any(word in lowered or word in normalized for word in COMMON if len(word) >= 6):
        problems.append("contient un mot de passe très courant")
    if re.fullmatch(r"(.)\1+", password):
        problems.append("un seul caractère répété")
    elif re.search(r"(.)\1{3,}", password):
        problems.append("suite de caractères identiques")
    if re.search(r"(?:19|20)\d{2}", password):
        problems.append("contient une année (facile à deviner)")
    for walk in WALKS:
        for index in range(len(walk) - 3):
            chunk = walk[index:index + 4]
            if chunk in lowered or chunk[::-1] in lowered:
                problems.append("suite de touches du clavier ou de chiffres/lettres")
                break
        else:
            continue
        break
    if re.fullmatch(r"[a-zA-Z]+", password) and len(password) < 16:
        problems.append("uniquement des lettres")
    if re.fullmatch(r"\d+", password):
        problems.append("uniquement des chiffres")
    return problems


def effective_entropy(password: str) -> float:
    """Estimation prudente : l'entropie brute est réduite quand des motifs faibles existent."""
    bits = raw_entropy(password)
    penalty = 0.0
    for problem in weaknesses(password):
        if "courant" in problem:
            penalty = max(penalty, bits * 0.85)
        elif "clavier" in problem or "année" in problem or "identiques" in problem:
            penalty += min(bits * 0.25, 14)
        elif "lettres" in problem or "chiffres" in problem:
            penalty += 4
    return max(0.0, bits - penalty)


def crack_time(bits: float) -> str:
    seconds = (2 ** bits) / 2 / GUESSES_PER_SECOND
    for limit, unit in ((60, "secondes"), (3600, "minutes"), (86400, "heures"),
                        (86400 * 365, "jours"), (86400 * 365 * 100, "ans")):
        if seconds < limit:
            divisor = {"secondes": 1, "minutes": 60, "heures": 3600, "jours": 86400, "ans": 86400 * 365}[unit]
            return f"{max(seconds / divisor, 0.01):.0f} {unit}" if seconds >= 1 else "instantané"
    return "plus d'un siècle"


def rate(password: str) -> tuple[str, float]:
    bits = effective_entropy(password)
    if bits < 28:
        return "très faible", bits
    if bits < 40:
        return "faible", bits
    if bits < 60:
        return "moyen", bits
    if bits < 80:
        return "bon", bits
    return "excellent", bits


def audit(passwords: list[str]) -> list[dict]:
    seen: dict[str, int] = {}
    for password in passwords:
        key = hashlib.sha256(password.encode("utf-8")).hexdigest()
        seen[key] = seen.get(key, 0) + 1
    rows = []
    for index, password in enumerate(passwords, 1):
        if not password:
            continue
        label, bits = rate(password)
        key = hashlib.sha256(password.encode("utf-8")).hexdigest()
        rows.append({
            "n": index, "longueur": len(password), "niveau": label, "bits": round(bits, 1),
            "temps": crack_time(bits), "reutilise": seen[key] > 1, "problemes": weaknesses(password),
        })
    return rows


def generate(length: int = 20, symbols: bool = True) -> str:
    length = max(8, min(128, length))
    alphabet = string.ascii_letters + string.digits + ("!@#$%^&*()-_=+[]{};:,.?" if symbols else "")
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if (re.search(r"[a-z]", value) and re.search(r"[A-Z]", value) and re.search(r"\d", value)
                and (not symbols or re.search(r"[^\w]", value))):
            return value


def passphrase(words: int = 5) -> str:
    syllables = ["ba", "be", "bi", "bo", "bu", "ka", "ke", "ki", "ko", "ku", "la", "le", "li", "lo", "lu",
                 "ma", "me", "mi", "mo", "mu", "na", "ne", "ni", "no", "nu", "ra", "re", "ri", "ro", "ru",
                 "sa", "se", "si", "so", "su", "ta", "te", "ti", "to", "tu", "va", "ve", "vi", "vo", "vu"]
    parts = ["".join(secrets.choice(syllables) for _ in range(3)) for _ in range(max(4, min(10, words)))]
    return "-".join(parts)
