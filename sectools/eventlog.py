"""Analyse des journaux d'évènements Windows : rafales d'échecs, comptes créés, journal effacé…"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
INTERESTING = {
    4625: "échec de connexion", 4624: "connexion réussie", 4720: "compte utilisateur créé",
    4732: "membre ajouté à un groupe local", 4728: "membre ajouté à un groupe global",
    1102: "journal de sécurité effacé", 7045: "nouveau service installé", 4698: "tâche planifiée créée",
    4688: "processus créé", 4672: "privilèges spéciaux attribués",
}


@dataclass(frozen=True)
class Event:
    id: int
    time: datetime
    computer: str
    data: dict[str, str]


@dataclass(frozen=True)
class Alert:
    severity: str
    title: str
    detail: str


def parse_events(xml_text: str) -> list[Event]:
    """Parse la sortie `wevtutil qe ... /f:xml` (suite d'éléments <Event>)."""
    cleaned = re.sub(r"<\?xml[^>]*\?>", "", xml_text)
    try:
        root = ET.fromstring(f"<Events>{cleaned}</Events>")
    except ET.ParseError:
        return []
    events = []
    for node in root.iter(f"{NS}Event"):
        system = node.find(f"{NS}System")
        if system is None:
            continue
        identifier = system.findtext(f"{NS}EventID") or "0"
        created = system.find(f"{NS}TimeCreated")
        stamp = (created.get("SystemTime") if created is not None else "") or ""
        try:
            moment = datetime.fromisoformat(re.sub(r"(\.\d{1,6})\d*Z$", r"\1+00:00", stamp.replace("Z", "Z")) if "." in stamp else stamp.replace("Z", "+00:00"))
        except ValueError:
            moment = datetime(1970, 1, 1)
        data = {}
        for item in node.iter(f"{NS}Data"):
            data[item.get("Name") or str(len(data))] = (item.text or "").strip()
        events.append(Event(int(identifier) if identifier.isdigit() else 0, moment,
                            system.findtext(f"{NS}Computer") or "", data))
    return events


FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
INVALID = re.compile(r"Invalid user (\S+) from (\S+)")
ACCEPTED = re.compile(r"Accepted \S+ for (\S+) from (\S+)")
USERADD = re.compile(r"new user: name=(\S+?),")
SUDO_FAIL = re.compile(r"sudo.*authentication failure.*ruser=(\S*)")


def parse_journal(text: str) -> list[Event]:
    """Sortie de `journalctl -o json` (une ligne JSON par entrée) → mêmes Event que Windows :
    4625 échec de connexion, 4624 réussite, 4720 compte créé."""
    import json

    events: list[Event] = []
    for line in text.splitlines():
        try:
            entry = json.loads(line)
            message = entry.get("MESSAGE", "")
            if isinstance(message, list):
                message = bytes(message).decode("utf-8", "replace")
            moment = datetime.fromtimestamp(int(entry.get("__REALTIME_TIMESTAMP", 0)) / 1_000_000)
        except (ValueError, TypeError, AttributeError, OverflowError, OSError):
            continue
        host = str(entry.get("_HOSTNAME", ""))
        for pattern, identifier in ((FAILED, 4625), (INVALID, 4625), (ACCEPTED, 4624)):
            found = pattern.search(message)
            if found:
                events.append(Event(identifier, moment, host, {"TargetUserName": found.group(1), "IpAddress": found.group(2)}))
                break
        else:
            found = USERADD.search(message)
            if found:
                events.append(Event(4720, moment, host, {"TargetUserName": found.group(1), "SubjectUserName": "système"}))
            elif SUDO_FAIL.search(message):
                events.append(Event(4625, moment, host, {"TargetUserName": "sudo", "IpAddress": "local"}))
    return events


def fetch_journal(count: int = 5000) -> str:
    from linuxsys import _run

    return _run(["journalctl", "-o", "json", "--no-pager", "-n", str(max(1, min(count, 20000))),
                 "-t", "sshd", "-t", "sudo", "-t", "useradd"], timeout=60)


def analyze(events: list[Event], burst: int = 8) -> list[Alert]:
    alerts: list[Alert] = []
    failures: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.id == 4625:
            ip = event.data.get("IpAddress", "")
            source = (ip if ip not in ("", "-", "::1", "127.0.0.1") else "") or event.data.get("WorkstationName") or "inconnue"
            failures[source].append(event)
    for source, items in sorted(failures.items(), key=lambda kv: -len(kv[1])):
        if len(items) >= burst:
            users = Counter(e.data.get("TargetUserName", "?") for e in items)
            names = ", ".join(f"{n} ({c})" for n, c in users.most_common(3))
            alerts.append(Alert("haute", f"Rafale d'échecs de connexion depuis {source}",
                                f"{len(items)} échecs ; comptes visés : {names}. Possible force brute."))
    for event in events:
        if event.id == 1102:
            alerts.append(Alert("critique", "Journal de sécurité effacé",
                                f"{event.time:%Y-%m-%d %H:%M} par {event.data.get('SubjectUserName', '?')} : un intrus efface souvent ses traces."))
        elif event.id == 4720:
            alerts.append(Alert("haute", "Compte utilisateur créé",
                                f"{event.data.get('TargetUserName', '?')} le {event.time:%Y-%m-%d %H:%M} par {event.data.get('SubjectUserName', '?')}."))
        elif event.id in (4732, 4728) and re.search(r"(?i)admin", " ".join(event.data.values())):
            alerts.append(Alert("critique", "Ajout à un groupe d'administrateurs",
                                f"{event.time:%Y-%m-%d %H:%M} : {event.data.get('MemberSid') or event.data.get('MemberName', '?')}."))
        elif event.id == 7045:
            path = event.data.get("ImagePath", "?")
            severity = "haute" if re.search(r"(?i)\\temp\\|\\appdata\\|powershell|cmd\.exe /c", path) else "moyenne"
            alerts.append(Alert(severity, "Nouveau service installé", f"{event.data.get('ServiceName', '?')} → {path}"))
        elif event.id == 4698:
            alerts.append(Alert("moyenne", "Tâche planifiée créée",
                                f"{event.data.get('TaskName', '?')} le {event.time:%Y-%m-%d %H:%M}."))
    successes = [e for e in events if e.id == 4624]
    for source, items in failures.items():
        if len(items) >= burst and any(s.data.get("IpAddress") == source for s in successes):
            alerts.append(Alert("critique", f"Connexion réussie depuis {source} après une rafale d'échecs",
                                "Le mot de passe a peut-être été trouvé : change-le et vérifie le compte."))
    order = {"critique": 0, "haute": 1, "moyenne": 2}
    alerts.sort(key=lambda a: order.get(a.severity, 3))
    return alerts


def summary(events: list[Event]) -> list[tuple[str, int]]:
    counts = Counter(e.id for e in events)
    return [(f"{eid} · {INTERESTING.get(eid, 'autre')}", n) for eid, n in counts.most_common(12)]


def fetch(log: str = "Security", count: int = 500, ids: tuple[int, ...] = tuple(INTERESTING)) -> str:
    """Lit le journal avec wevtutil (Windows ; « Security » demande les droits administrateur)."""
    from winsys import run_command

    if log not in ("Security", "System", "Application"):
        raise ValueError("journal non autorisé")
    query = "*[System[" + " or ".join(f"(EventID={i})" for i in ids) + "]]"
    return run_command(["wevtutil", "qe", log, f"/q:{query}", f"/c:{max(1, min(count, 5000))}", "/rd:true", "/f:xml"], timeout=60)
