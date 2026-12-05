"""Read-only local capability checks for the diagnostics screen."""

from __future__ import annotations

import os
import platform
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class Diagnostic:
    name: str
    status: str
    detail: str


def collect_diagnostics() -> tuple[Diagnostic, ...]:
    is_windows = os.name == "nt"
    try:
        import tkinter

        tk_status = "Disponible"
        tk_detail = f"Tcl/Tk {tkinter.TclVersion:g}/{tkinter.TkVersion:g}"
    except ImportError as error:
        tk_status = "Indisponible"
        tk_detail = str(error)
    return (
        Diagnostic("Système", platform.platform(), sys.version.split()[0]),
        Diagnostic(
            "Interface Tk",
            tk_status,
            tk_detail,
        ),
        Diagnostic(
            "AMSI",
            "Optionnel" if is_windows else "Indisponible",
            "Analyse manuelle des scripts via le fournisseur Windows."
            if is_windows
            else "AMSI nécessite Windows.",
        ),
        Diagnostic(
            "DPAPI",
            "Disponible" if is_windows else "Indisponible",
            "Chiffrement de quarantaine lié au compte Windows."
            if is_windows
            else "La quarantaine chiffrée nécessite Windows.",
        ),
        Diagnostic(
            "Mode de protection",
            "À la demande",
            "Aucun pilote noyau ni blocage avant exécution n'est installé.",
        ),
        Diagnostic(
            "Exécutable",
            "Empaqueté" if getattr(sys, "frozen", False) else "Mode Python",
            "Cette application n'est pas signée par un éditeur commercial.",
        ),
    )
