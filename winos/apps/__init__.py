"""Applications de Sentinelle OS (style Windows 11). Chaque module expose `run(arg: str = "")`."""

from __future__ import annotations

import importlib

NAMES = {
    "explorer": "explorer", "notepad": "notepad", "calc": "calc", "terminal": "terminal", "taskmgr": "taskmgr",
    "settings": "settings", "installer": "installer", "paint": "paint", "photos": "photos", "clock": "clock",
    "calendar": "calendar", "snip": "snip", "store": "programs", "updates": "updates", "disks": "disks",
    "browser": "browser", "code": "editor", "sentinelle": "securite", "media": "media", "crashscreen": "crashscreen", "notes": "notes", "todo": "todo", "weather": "weather", "sysinfo": "sysinfo",
    "eventlog": "eventlog", "devmgr": "devmgr", "recorder": "recorder", "archive": "archive", "oobe": "oobe",
}


def run_app(name: str, arg: str = "") -> None:
    module = NAMES.get(name)
    if module is None:
        raise SystemExit(f"Application inconnue : {name}")
    from ..errors import install_excepthook
    install_excepthook(name)
    importlib.import_module(f"winos.apps.{module}").run(arg)
