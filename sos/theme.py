"""Palette noir / blanc / bleu partagée par tout l'environnement."""

from __future__ import annotations

import sys

BG = "#000000"
PANEL = "#050d16"
ALT = "#081a2b"
TEXT = "#ffffff"
MUTED = "#8cc4ec"
ACCENT = "#1e9bf0"
HOVER = "#12507f"
DIM = "#3a5a78"
MONO = "Consolas" if sys.platform == "win32" else "DejaVu Sans Mono"

LOGO = (
    "      /\\      ",
    "     /  \\     ",
    "    / /\\ \\    ",
    "   / /  \\ \\   ",
    "  / / () \\ \\  ",
    " /_/______\\_\\ ",
)
