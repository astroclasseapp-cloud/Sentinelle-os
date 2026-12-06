"""Thèmes de l'interface Sentinelle : « win11 » (Fluent sombre, par défaut dans Sentinelle OS) et « hacker » (terminal noir/blanc/bleu).

Le thème se choisit dans les Paramètres de Sentinelle OS (Personnalisation > Style de Sécurité Sentinelle) :
variable d'environnement SENTINELLE_APP_THEME, sinon "app_theme" dans ~/.config/sentinelle/shell.json, sinon win11.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HACKER = {
    "name": "hacker", "BG": "#000000", "PANEL": "#000000", "PANEL_ALT": "#081a2b", "TEXT": "#ffffff", "MUTED": "#8cc4ec",
    "ACCENT": "#1e9bf0", "WARNING": "#ffffff", "DANGER": "#ffffff", "HOVER": "#12507f", "BORDER": "#1e9bf0",
    "BAR_BG": "#ffffff", "BAR_FG": "#000000", "BTN_BG": "#ffffff", "BTN_FG": "#000000", "SEL_BG": "#ffffff", "SEL_FG": "#0b6fb8",
    "HEAD_BG": "#ffffff", "HEAD_FG": "#0b6fb8", "DISABLED": "#3f6482",
    "MONO": "Consolas" if sys.platform == "win32" else "DejaVu Sans Mono",
}

WIN11 = {
    "name": "win11", "BG": "#202020", "PANEL": "#2b2b2b", "PANEL_ALT": "#323232", "TEXT": "#ffffff", "MUTED": "#b8b8b8",
    "ACCENT": "#60cdff", "WARNING": "#fce100", "DANGER": "#ff99a4", "HOVER": "#454545", "BORDER": "#3b3b3b",
    "BAR_BG": "#2b2b2b", "BAR_FG": "#ffffff", "BTN_BG": "#333333", "BTN_FG": "#ffffff", "SEL_BG": "#2b2b2b", "SEL_FG": "#60cdff",
    "HEAD_BG": "#2b2b2b", "HEAD_FG": "#e6e6e6", "DISABLED": "#6b6b6b",
    "MONO": "Segoe UI" if sys.platform == "win32" else "Inter",
}

# libellés Windows 11 des commandes du thème hacker
LABELS = {
    "./scan --full": "Analyse complète", "./scan --quick": "Analyse rapide", "./scan --live": "Analyse active", "./defender": "Defender",
    "cd dossier": "Choisir un dossier", "open fichiers": "Choisir des fichiers", "exec": "Analyser", "kill": "Arrêter",
    "protection en direct": "Protection en temps réel", "autopilote IA": "Autopilote IA", "processus": "Processus",
    "démarrage": "Démarrage", "audit": "Audit", "outils ▾": "Outils ▾", "signatures": "Signatures", "import": "Importer",
    "règles": "Règles", "exclusions": "Exclusions", "historique": "Historique", "neutraliser la sélection": "Neutraliser la sélection",
    "neutraliser les alertes élevées": "Neutraliser les alertes élevées", "quarantaine": "Quarantaine", "export json": "Exporter (JSON)",
}


def _configured_name() -> str:
    name = os.environ.get("SENTINELLE_APP_THEME", "").strip().lower()
    if name:
        return name
    try:
        cfg = Path(os.environ.get("SENTINELLE_CONFIG", str(Path.home() / ".config" / "sentinelle" / "shell.json")))
        return str(json.loads(cfg.read_text(encoding="utf-8")).get("app_theme", "")).lower() or "win11"
    except (OSError, ValueError):
        return "win11"


def current() -> dict:
    return HACKER if _configured_name() == "hacker" else WIN11


def label(text: str, theme: dict) -> str:
    """Texte d'un bouton : crochets « [ texte ] » façon terminal, ou libellé simple façon Windows 11."""
    if theme["name"] == "hacker":
        return f"[ {text} ]"
    return LABELS.get(text, text[:1].upper() + text[1:])
