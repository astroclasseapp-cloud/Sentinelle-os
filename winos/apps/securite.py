"""Sécurité Sentinelle : ouvre l'antivirus / suite d'outils Sentinelle (le bureau hacker d'origine) dans une fenêtre."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

APP_DIR = Path(os.environ.get("SENTINELLE_APP", "/opt/sentinelle"))


def run(arg: str = "") -> None:
    script = APP_DIR / "sentinelle.py"
    if not script.exists():
        script = Path(__file__).resolve().parents[2] / "sentinelle.py"
    env = dict(os.environ)
    env.pop("SENTINELLE_LIVE", None)  # fenêtre normale, pas plein écran
    subprocess.Popen([sys.executable, str(script)], cwd=str(script.parent), env=env, start_new_session=True)
