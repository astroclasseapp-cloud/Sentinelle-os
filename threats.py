"""Techniques de détection supplémentaires (analyse statique, rien n'est exécuté)."""

from __future__ import annotations

import base64
import binascii
import re
from pathlib import PurePath

DISGUISE_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".txt", ".mp3", ".mp4",
    ".doc", ".docx", ".xls", ".xlsx", ".zip",
}
CODE_EXTENSIONS = {".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
                   ".bat", ".cmd", ".hta"}
BIDI_CONTROLS = ("‪", "‫", "‭", "‮", "⁦", "⁧", "⁨")
_BASE64 = re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}")
_PAYLOAD_MARKERS = (
    b"downloadstring", b"downloadfile", b"invoke-webrequest", b"invoke-expression",
    b"iex(", b"iex ", b"net.webclient", b"frombase64string", b"virtualalloc",
    b"reflection.assembly", b"-windowstyle hidden", b"vssadmin delete",
    b"mimikatz", b"amsiinitfailed", b"start-bitstransfer",
)
_CHARCODE = re.compile(rb"(?:\[char\]\s*\d+[^\r\n]{0,8}){12,}|fromcharcode\s*\((?:\s*\d+\s*,){20,}"
                       rb"|(?:chrw?\(\d+\)\s*&\s*){12,}")
_EXFILTRATION = (b"discord.com/api/webhooks/", b"discordapp.com/api/webhooks/",
                 b"api.telegram.org/bot")
_RANSOM_NAME = re.compile(
    r"(readme|read_me|how[_ -]?to|decrypt|recover|restore|ransom).*\.(txt|html?|hta)$", re.I
)
MAX_BLOBS = 20


def decoded_payloads(sample: bytes) -> list[bytes]:
    """Textes cachés en base64 (UTF-8 ou UTF-16, comme PowerShell -EncodedCommand)."""
    results: list[bytes] = []
    for index, match in enumerate(_BASE64.finditer(sample)):
        if index >= MAX_BLOBS:
            break
        blob = match.group(0)[: 256 * 1024]
        blob = blob.rstrip(b"=")
        blob = blob[: len(blob) - len(blob) % 4 if len(blob) % 4 == 1 else len(blob)]
        try:
            data = base64.b64decode(blob + b"=" * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(data) > 1 and data[1::2].count(0) > len(data) // 3:
            data = data.replace(b"\0", b"")
        results.append(data.lower())
    return results


def extra_threats(filename: str, sample: bytes, lowered: bytes) -> list[tuple[str, str, str]]:
    """Renvoie des triplets (catégorie, gravité, explication)."""
    found: list[tuple[str, str, str]] = []
    suffix = PurePath(filename).suffix.lower()

    if any(control in filename for control in BIDI_CONTROLS):
        found.append(("Nom trompeur", "Élevée",
                      "Le nom contient un caractère invisible qui inverse le sens de lecture."))
    if suffix in DISGUISE_EXTENSIONS and sample.startswith(b"MZ") and len(sample) >= 64:
        offset = int.from_bytes(sample[0x3C:0x40], "little")
        if sample[offset : offset + 4] == b"PE\0\0":
            found.append(("Exécutable déguisé", "Élevée",
                          f"Un programme Windows se fait passer pour un fichier {suffix}."))
    if filename.lower() == "autorun.inf" and re.search(
        rb"^\s*(open|shellexecute|shell\\\w+\\command)\s*=", lowered, re.M
    ):
        found.append(("Lancement automatique", "Moyenne",
                      "Ce fichier autorun.inf demande l'exécution d'un programme."))
    if suffix == ".pdf" and (b"/openaction" in lowered or b"/aa" in lowered) and (
        b"/javascript" in lowered or b"/launch" in lowered
    ):
        found.append(("PDF actif", "Moyenne",
                      "Le PDF déclenche du code ou un programme à l'ouverture."))
    if suffix in CODE_EXTENSIONS:
        for payload in decoded_payloads(sample):
            hits = [m.decode() for m in _PAYLOAD_MARKERS if m in payload]
            if hits:
                found.append(("Charge encodée", "Élevée",
                              "Du code caché en base64 contient : " + ", ".join(hits[:4]) + "."))
                break
        if _CHARCODE.search(lowered):
            found.append(("Code obscurci", "Moyenne",
                          "Le texte est reconstruit caractère par caractère pour masquer son sens."))
    is_program = sample.startswith(b"MZ")
    if suffix in CODE_EXTENSIONS or is_program:
        # Les programmes stockent parfois leurs textes en UTF-16.
        text = lowered.replace(b"\0", b"") if is_program else lowered
        if any(marker in text for marker in _EXFILTRATION):
            found.append(("Envoi de données", "Moyenne",
                          "Contient une adresse de messagerie souvent utilisée pour voler des données."))
        if b"login data" in text and b"cryptunprotectdata" in text:
            found.append(("Vol de mots de passe", "Élevée",
                          "Vise la base de mots de passe des navigateurs."))
        if b"getasynckeystate" in text and b"setwindowshookex" in text:
            found.append(("Enregistreur de frappe", "Moyenne",
                          "Utilise les fonctions de surveillance du clavier (jeux et outils aussi)."))
    if _RANSOM_NAME.search(filename):
        if b"bitcoin" in lowered and (b"decrypt" in lowered or "chiffr".encode() in lowered):
            found.append(("Note de rançon", "Élevée",
                          "Ce texte réclame un paiement pour déchiffrer des fichiers."))
    return found
