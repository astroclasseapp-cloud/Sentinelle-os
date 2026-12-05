"""Règles de décision de l'autopilote : que faire, selon le mode et le niveau de certitude.

Principe : une certitude (signature locale, verdict AMSI, fichier de test) permet une
action définitive. Un simple soupçon ne permet qu'une action réversible (geler, couper
le réseau, désactiver un démarrage avec sauvegarde), et seulement dans les modes qui le
prévoient. Le mode « observation » n'agit jamais.
"""

from __future__ import annotations

from dataclasses import dataclass

from analysis_tools import location_risks
from realtime import auto_eligible
from remediation import installed_location

MODES = ("observation", "prudent", "équilibré", "offensif")
DESCRIPTIONS = {
    "observation": "ne fait que rapporter",
    "prudent": "neutralise les certitudes ; gèle les cas très suspects",
    "équilibré": "prudent + gèle les suspects, désactive les démarrages dangereux",
    "offensif": "équilibré + coupe le réseau et neutralise les fichiers très suspects",
}
_ZONES = ("\\appdata\\", "\\downloads\\", "\\users\\public\\", "\\temp\\", "\\desktop\\")


@dataclass(frozen=True)
class Action:
    kind: str  # freeze, block_network, neutralize, disable_startup, enable_defender, panic
    target: str
    reason: str
    process: object = None
    entry: object = None
    sha: str = ""
    certain: bool = False  # certitude : jamais retardée par la limite d'actions


def in_user_zone(path: str) -> bool:
    lowered = path.replace("/", "\\").lower()
    return any(zone in lowered for zone in _ZONES)


def plan_process(mode: str, process, score: int, reasons, signed: bool) -> list[Action]:
    impostor = any(str(r).startswith("IMPOSTEUR") for r in reasons)
    if mode == "observation" or score < 60 or not process.image:
        return []
    if signed is not False and not impostor:
        return []  # signature valide ou indéterminée : aucune action sur un simple soupçon
    if installed_location(process.image):
        return []
    if not (location_risks(process.image, process.name) or in_user_zone(process.image)):
        return []
    why = f"score {score}/100 : " + " ; ".join(reasons[:3])
    actions: list[Action] = []
    if mode == "prudent":
        if score >= 80:
            actions.append(Action("freeze", process.image, why, process=process))
        return actions
    actions.append(Action("freeze", process.image, why, process=process))
    if mode == "offensif":
        actions.append(Action("block_network", process.image, why, process=process))
        if score >= 80:
            actions.append(Action("neutralize", process.image, why))
    elif score >= 85:
        actions.append(Action("block_network", process.image, why, process=process))
    return actions


def plan_findings(mode: str, findings) -> list[Action]:
    if mode == "observation":
        return []
    actions: dict[str, Action] = {}
    for finding in findings:
        path = finding.path
        if "!" in path and not _plain_file(path):
            continue
        if auto_eligible(finding):
            actions.setdefault(path, Action(
                "neutralize", path, f"{finding.category} : certitude", sha=finding.sha256,
                certain=True))
        elif (mode == "offensif" and finding.severity in ("Élevée", "Critique")
              and in_user_zone(path)):
            actions.setdefault(path, Action(
                "neutralize", path, f"{finding.category} ({finding.severity}) en zone utilisateur",
                sha=finding.sha256))
    return list(actions.values())


def _plain_file(path: str) -> bool:
    import os

    return os.path.isfile(path)


def plan_startup(mode: str, entry, score: int, signed: bool | None) -> list[Action]:
    if mode in ("observation", "prudent") or signed is not False or score < 70 or entry is None:
        return []
    return [Action("disable_startup", entry.name,
                   f"nouveau démarrage automatique risqué : {entry.command}", entry=entry)]


def plan_defender(mode: str) -> list[Action]:
    if mode == "observation":
        return []
    return [Action("enable_defender", "Microsoft Defender",
                   "protection en temps réel désactivée", certain=True)]


def plan_canary(mode: str) -> list[Action]:
    if mode == "observation":
        return []
    return [Action("panic", "programmes de zones à risque",
                   "fichier leurre modifié : rançongiciel possible", certain=True)]
