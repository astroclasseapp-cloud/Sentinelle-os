"""Catalogue des applications du système + lancement (apps internes, programmes Wine, VSCodium)."""

from __future__ import annotations

import configparser
import os
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

PKG_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class App:
    key: str
    title: str
    icon: str
    command: tuple[str, ...] = ()      # vide → application interne `winos.apps <key>`
    start_pinned: bool = True
    category: str = "Système"


def _internal(key: str, title: str, icon: str, **kw) -> App:
    return App(key, title, icon, **kw)


APPS: dict[str, App] = {a.key: a for a in (
    _internal("explorer", "Explorateur de fichiers", "folder"),
    _internal("browser", "Navigateur", "browser", command=("sentinelle-browser",)),
    _internal("code", "Visual Studio Code", "code", command=("sentinelle-code",)),
    _internal("notepad", "Bloc-notes", "notepad"),
    _internal("terminal", "Terminal", "terminal"),
    _internal("sentinelle", "Sécurité Sentinelle", "shield", command=("sentinelle-security",)),
    _internal("settings", "Paramètres", "settings"),
    _internal("calc", "Calculatrice", "calc"),
    _internal("taskmgr", "Gestionnaire des tâches", "taskmgr"),
    _internal("paint", "Paint", "paint"),
    _internal("photos", "Photos", "photos"),
    _internal("clock", "Horloge", "clock"),
    _internal("calendar", "Calendrier", "calendar"),
    _internal("snip", "Outil Capture d'écran", "snip"),
    _internal("installer", "Installer un programme", "installer"),
    _internal("media", "Lecteur multimédia", "media", command=("sentinelle-media",)),
    _internal("office", "Bureautique", "office", command=("libreoffice",), start_pinned=False),
    _internal("store", "Programmes installés", "installer", start_pinned=False),
    _internal("updates", "Mises à jour", "network", start_pinned=False),
    _internal("disks", "Disques", "disk", start_pinned=False),
    _internal("notes", "Pense-bêtes", "notes"),
    _internal("todo", "Tâches", "todo"),
    _internal("weather", "Météo", "weather"),
    _internal("sysinfo", "Informations système", "sysinfo", start_pinned=False),
    _internal("eventlog", "Observateur d'événements", "eventlog", start_pinned=False),
    _internal("devmgr", "Gestionnaire de périphériques", "devmgr", start_pinned=False),
    _internal("recorder", "Enregistreur audio", "recorder", start_pinned=False),
    _internal("archive", "Archives", "zip", start_pinned=False),
    _internal("pdf", "Lecteur PDF", "pdf", command=("zathura",), start_pinned=False),
)}

PROGRAMS_DIR = Path(os.environ.get("SENTINELLE_PROGRAMS", Path.home() / ".local" / "share" / "applications" / "wine"))


def find_wine() -> str | None:
    return shutil.which("wine64") or shutil.which("wine")


def run_exe(path: str, args: list[str] | None = None) -> subprocess.Popen | None:
    """Lance un .exe (ou .msi/.bat/.lnk) via Wine ; None si Wine n'est pas installé."""
    wine = find_wine()
    if not wine:
        return None
    env = dict(os.environ, WINEDEBUG=os.environ.get("WINEDEBUG", "-all"))
    lower = path.lower()
    if lower.endswith(".msi"):
        cmd = [wine, "msiexec", "/i", path]
    elif lower.endswith((".bat", ".cmd")):
        cmd = [wine, "cmd", "/c", path]
    elif lower.endswith(".lnk"):
        cmd = [wine, "start", "/unix", path]
    else:
        cmd = [wine, path]
    cmd += args or []
    return subprocess.Popen(cmd, env=env, cwd=str(Path(path).parent) if os.path.isabs(path) else None,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def installed_windows_programs() -> list[App]:
    """Programmes Windows installés (raccourcis .desktop créés par Wine)."""
    found: list[App] = []
    roots = [Path.home() / ".local" / "share" / "applications"]
    seen: set[str] = set()
    for root in roots:
        if not root.is_dir():
            continue
        for desktop in sorted(root.rglob("*.desktop")):
            parser = configparser.ConfigParser(interpolation=None, strict=False)
            try:
                parser.read(desktop, encoding="utf-8")
                entry = parser["Desktop Entry"]
            except (configparser.Error, KeyError, UnicodeDecodeError, OSError):
                continue
            exec_line = entry.get("Exec", "")
            if "wine" not in exec_line.lower() or entry.get("NoDisplay", "false").lower() == "true":
                continue
            name = entry.get("Name", desktop.stem)
            if name in seen:
                continue
            seen.add(name)
            key = "wine:" + str(desktop)
            found.append(App(key, name, "installer", command=("__desktop__", str(desktop)), start_pinned=False, category="Windows"))
    return found


def _desktop_exec(desktop: str) -> list[str]:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read(desktop, encoding="utf-8")
    line = parser["Desktop Entry"].get("Exec", "")
    for code in ("%f", "%F", "%u", "%U", "%i", "%c", "%k"):
        line = line.replace(code, "")
    return shlex.split(line)


def launch(target: str) -> subprocess.Popen | None:
    """Lance une application par sa clé (`explorer`, `settings:reseau`, `wine:/chemin/x.desktop`, `/chemin/x.exe`)."""
    key, _, arg = target.partition(":")
    env = dict(os.environ, PYTHONPATH=str(PKG_ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    if target.lower().endswith((".exe", ".msi", ".bat", ".lnk")):
        return run_exe(target)
    if target.startswith("wine:"):
        try:
            return subprocess.Popen(_desktop_exec(target[5:]), env=env, start_new_session=True,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, KeyError, ValueError):
            return None
    app = APPS.get(key)
    if app is None:
        return None
    if app.command and app.command[0] != "__desktop__":
        exe = shutil.which(app.command[0])
        if exe:
            return subprocess.Popen([exe, *app.command[1:], *([arg] if arg else [])], env=env, start_new_session=True,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if key not in ("terminal",):
            return _internal_launch(key, arg, env) if key in INTERNAL_FALLBACK else None
    return _internal_launch(key, arg, env)


INTERNAL_FALLBACK = {"browser", "code", "sentinelle", "media"}


def _internal_launch(key: str, arg: str, env: dict) -> subprocess.Popen:
    cmd = [sys.executable, "-m", "winos.apps", key]
    if arg:
        cmd.append(arg)
    return subprocess.Popen(cmd, env=env, cwd=str(PKG_ROOT), start_new_session=True)
