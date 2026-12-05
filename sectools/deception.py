"""Défense par leurres : quiconque touche un piège est, par définition, un intrus.

Rien ici n'attaque personne. Le principe est de retourner le temps et l'information
contre l'intrus, uniquement sur NOTRE machine :
  * faux services (SSH, FTP, Telnet, page de connexion web) qui ne servent à rien d'autre
    qu'à détecter les sondes ; le « tarpit » fait goutter la réponse pour faire perdre du
    temps aux scanners ;
  * faux fichiers « appâts » (mots de passe, portefeuille, clé) contenant des jetons uniques :
    si un jeton est ensuite utilisé sur le faux service web, on SAIT que le fichier a été volé ;
  * blocage automatique de l'adresse source dans le pare-feu Windows (jamais pour le
    local/loopback, jamais le réseau privé sans autorisation explicite) ;
  * journal de preuves chaîné par empreintes (toute altération est détectable) et rapport
    à transmettre à la police, à l'hébergeur ou à cybermalveillance.gouv.fr.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

MAX_CONNECTIONS = 40
MAX_READ = 512
MAX_BLOCKS = 200
RULE_PREFIX = "SentinelleOS leurre "
BANNERS = {
    "ssh": b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
    "ftp": b"220 ProFTPD Server (maintenance) ready.\r\n",
    "telnet": b"\r\nlogin: ",
    "http": b"",
}
LOGIN_PAGE = (b"<html><head><title>Administration</title></head><body><h3>Console d'administration</h3>"
              b"<form method=post><input name=user><input name=pass type=password>"
              b"<input type=submit></form></body></html>")


def sanitize(data: bytes, limit: int = 200) -> str:
    """Texte sûr pour le journal : imprimable uniquement, tronqué."""
    text = data[:limit].decode("latin-1", "replace")
    return "".join(c if c.isprintable() else "." for c in text)


# --------------------------------------------------------------------------- preuves
class EvidenceLog:
    """Journal JSONL chaîné : chaque ligne contient l'empreinte de la précédente."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.lock = threading.Lock()
        self.last = self._last_hash()

    def _last_hash(self) -> str:
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
            return json.loads(lines[-1])["hash"] if lines else "0" * 64
        except (OSError, ValueError, KeyError, IndexError):
            return "0" * 64

    @staticmethod
    def _digest(previous: str, record: dict) -> str:
        body = json.dumps(record, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256((previous + body).encode("utf-8")).hexdigest()

    def append(self, kind: str, source: str, detail: str, **extra) -> dict:
        with self.lock:
            record = {"time": datetime.now().astimezone().isoformat(timespec="seconds"),
                      "kind": kind, "source": source, "detail": detail[:300], **extra}
            record["prev"] = self.last
            record["hash"] = self._digest(self.last, {k: v for k, v in record.items() if k not in ("hash",)})
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            self.last = record["hash"]
            return record

    def entries(self) -> list[dict]:
        try:
            return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
        except (OSError, ValueError):
            return []

    def verify(self) -> tuple[bool, int | None]:
        """(intact ?, numéro de la première ligne altérée)."""
        previous = "0" * 64
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return True, None
        for number, line in enumerate(lines, 1):
            try:
                record = json.loads(line)
                claimed = record.pop("hash")
                if record.get("prev") != previous or claimed != self._digest(previous, record):
                    return False, number
                previous = claimed
            except (ValueError, KeyError, TypeError):
                return False, number
        return True, None


def evidence_report(log: EvidenceLog) -> str:
    entries = log.entries()
    intact, bad = log.verify()
    by_source: dict[str, list[dict]] = {}
    for entry in entries:
        by_source.setdefault(entry.get("source", "?"), []).append(entry)
    lines = ["RAPPORT D'INCIDENT — Sentinelle OS (leurres)",
             f"Généré le {datetime.now().astimezone():%Y-%m-%d %H:%M:%S %Z}",
             f"Intégrité du journal : {'INTACT' if intact else f'ALTÉRÉ à partir de la ligne {bad}'} "
             f"({len(entries)} évènement(s), dernière empreinte {log.last[:16]}…)", ""]
    if not by_source:
        lines.append("Aucun évènement enregistré.")
    for source, items in sorted(by_source.items(), key=lambda kv: -len(kv[1])):
        kinds = sorted({i.get("kind", "?") for i in items})
        ports = sorted({str(i["port"]) for i in items if "port" in i})
        lines.append(f"Source {source} — {len(items)} évènement(s) du {items[0]['time']} au {items[-1]['time']}")
        lines.append(f"    types : {', '.join(kinds)}" + (f" ; ports visés : {', '.join(ports)}" if ports else ""))
        for item in items[:8]:
            lines.append(f"    {item['time']}  {item['kind']}: {item['detail'][:110]}")
        if len(items) > 8:
            lines.append(f"    … {len(items) - 8} autre(s)")
        lines.append("")
    lines += ["Que faire de ce rapport :",
              "  • Conserve le fichier du journal tel quel (les empreintes prouvent qu'il n'a pas été modifié).",
              "  • Tu peux porter plainte et joindre ce rapport (commissariat, gendarmerie, ou en ligne).",
              "  • Tu peux signaler l'adresse à son hébergeur/fournisseur (adresse « abuse » de l'opérateur).",
              "  • En France : cybermalveillance.gouv.fr propose de l'aide et des conseils.",
              "  • Ne réponds pas à l'intrus et n'essaie pas d'accéder à sa machine : c'est illégal, même en réponse.",
              "Remarque : une adresse IP peut être usurpée ou être celle d'une victime (machine piratée, VPN)."]
    return "\n".join(lines)


# --------------------------------------------------------------------------- pare-feu
def is_blockable(address: str, block_private: bool = False) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return False
    if (ip.is_private or ip.is_link_local) and not block_private:
        return False
    return True


def _nft(*args: str) -> str:
    from linux_tools import _nft as run

    return run(*args)


NFT_TABLE = ("inet", "sentinelle_defense")


def block_ip(address: str, block_private: bool = False) -> str:
    """Règle entrante bloquante : pare-feu Windows (netsh) ou nftables (Linux) ; droits administrateur requis."""
    if not is_blockable(address, block_private):
        raise ValueError(f"{address} ne sera pas bloquée (local, privée ou invalide)")
    if len(blocked_ips()) >= MAX_BLOCKS:
        raise OSError("trop de blocages actifs : retire-en avant d'en ajouter")
    ip = str(ipaddress.ip_address(address))
    if os.name != "nt":
        _nft("add", "table", *NFT_TABLE)
        _nft("add", "chain", *NFT_TABLE, "input", "{ type filter hook input priority -10 ; }")
        family = "ip6" if ":" in ip else "ip"
        _nft("add", "rule", *NFT_TABLE, "input", family, "saddr", ip, "drop", "comment", f'"{RULE_PREFIX}{ip}"')
        return ip
    from winsys import run_command

    run_command(["netsh", "advfirewall", "firewall", "add", "rule", f"name={RULE_PREFIX}{ip}", "dir=in",
                 "action=block", f"remoteip={ip}", "enable=yes"], timeout=30)
    return ip


def _nft_rules() -> list[tuple[str, str]]:
    try:
        output = _nft("-a", "list", "chain", *NFT_TABLE, "input")
    except OSError:
        return []
    found = []
    for line in output.splitlines():
        match = re.search(re.escape(RULE_PREFIX) + r'(\S+)"\s*# handle (\d+)', line)
        if match:
            found.append((match.group(1), match.group(2)))
    return found


def unblock_ip(address: str) -> None:
    ip = str(ipaddress.ip_address(address))
    if os.name != "nt":
        for found_ip, handle in _nft_rules():
            if found_ip == ip:
                _nft("delete", "rule", *NFT_TABLE, "input", "handle", handle)
        return
    from winsys import run_command

    run_command(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE_PREFIX}{ip}"], timeout=30)


def blocked_ips() -> list[str]:
    if os.name != "nt":
        return sorted({ip for ip, _handle in _nft_rules()})
    from winsys import run_command

    try:
        output = run_command(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"], timeout=60)
    except OSError:
        return []
    return sorted(set(re.findall(re.escape(RULE_PREFIX) + r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39})", output)))


# --------------------------------------------------------------------------- appâts
DECOY_FILES = {
    "mots_de_passe.txt": "Comptes (NE PAS PARTAGER)\nmail : {user} / {password}\nbanque : {user}2 / {password}x\n",
    "wallet_backup.json": '{{"seed": "{token} {token2}", "note": "sauvegarde"}}\n',
    "acces_serveur_ssh.txt": "serveur : 10.0.0.250\nutilisateur : {user}\nmot de passe : {password}\n",
}


@dataclass
class DecoyFiles:
    folder: Path
    tokens: dict[str, str] = field(default_factory=dict)  # jeton → fichier
    fingerprints: dict[str, str] = field(default_factory=dict)

    def create(self) -> list[Path]:
        self.folder.mkdir(parents=True, exist_ok=True)
        made = []
        for name, template in DECOY_FILES.items():
            token = f"LEURRE-{secrets.token_hex(4)}"
            content = template.format(user=f"admin_{secrets.token_hex(2)}", password=token, token=token,
                                      token2=f"LEURRE-{secrets.token_hex(4)}")
            for found in re.findall(r"LEURRE-[0-9a-f]{8}", content):
                self.tokens[found] = name
            path = self.folder / name
            path.write_text(content, encoding="utf-8")
            self.fingerprints[name] = hashlib.sha256(content.encode()).hexdigest()
            made.append(path)
        return made

    def check(self) -> list[tuple[str, str]]:
        """Appâts supprimés ou modifiés (signe typique de rançongiciel ou d'intrus)."""
        problems = []
        for name, expected in self.fingerprints.items():
            path = self.folder / name
            try:
                current = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                problems.append((name, "supprimé ou illisible"))
                continue
            if current != expected:
                problems.append((name, "modifié"))
        return problems

    def match_token(self, data: bytes) -> str | None:
        text = data.decode("latin-1", "replace")
        for token, name in self.tokens.items():
            if token in text:
                return name
        return None


# --------------------------------------------------------------------------- faux services
@dataclass
class Hit:
    time: str
    source: str
    port: int
    kind: str
    data: str
    token_file: str | None = None


class DecoyServer:
    def __init__(self, kind: str, port: int, on_hit: Callable[[Hit], None], decoys: DecoyFiles | None = None,
                 bind: str = "0.0.0.0", trickle: float = 1.0, max_seconds: float = 20.0) -> None:
        if kind not in BANNERS:
            raise ValueError(f"type de leurre inconnu : {kind}")
        self.kind, self.port, self.on_hit, self.decoys = kind, port, on_hit, decoys
        self.bind, self.trickle, self.max_seconds = bind, trickle, max_seconds
        self.socket: socket.socket | None = None
        self.stop_event = threading.Event()
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def start(self) -> int:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name != "nt":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.bind, self.port))
        except OSError:
            listener.close()
            raise
        listener.listen(16)
        listener.settimeout(0.5)
        self.socket = listener
        self.port = listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True, name=f"leurre-{self.kind}").start()
        return self.port

    def stop(self) -> None:
        self.stop_event.set()
        if self.socket is not None:
            try:
                self.socket.close()
            except OSError:
                pass

    def _accept(self) -> None:
        while not self.stop_event.is_set():
            try:
                connection, address = self.socket.accept()  # type: ignore[union-attr]
            except socket.timeout:
                continue
            except OSError:
                return
            if not self.slots.acquire(blocking=False):
                connection.close()
                continue
            threading.Thread(target=self._serve, args=(connection, address[0]), daemon=True).start()

    def _emit(self, source: str, data: bytes, token_file: str | None = None) -> None:
        try:
            self.on_hit(Hit(datetime.now().astimezone().isoformat(timespec="seconds"), source, self.port,
                            self.kind, sanitize(data), token_file))
        except Exception:
            pass

    def _serve(self, connection: socket.socket, source: str) -> None:
        try:
            connection.settimeout(2.0)
            received = b""
            if self.kind == "http":
                received = self._read(connection)
                token_file = self.decoys.match_token(received) if self.decoys else None
                self._emit(source, received.split(b"\r\n", 1)[0] + b" | " + received[-120:], token_file)
                time.sleep(min(self.trickle, 2.0))
                connection.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
                                   + str(len(LOGIN_PAGE)).encode() + b"\r\n\r\n" + LOGIN_PAGE)
            else:
                self._emit(source, b"(connexion)")
                deadline = time.monotonic() + self.max_seconds
                for byte in BANNERS[self.kind]:  # tarpit : un octet à la fois
                    if time.monotonic() > deadline or self.stop_event.is_set():
                        break
                    connection.sendall(bytes([byte]))
                    time.sleep(self.trickle)
                received = self._read(connection)
                if received:
                    token_file = self.decoys.match_token(received) if self.decoys else None
                    self._emit(source, received, token_file)
        except OSError:
            pass
        finally:
            try:
                connection.close()
            finally:
                self.slots.release()

    @staticmethod
    def _read(connection: socket.socket, wait: float = 4.0) -> bytes:
        """Lecture bornée en taille ET en durée globale (anti-« slowloris »)."""
        data = b""
        deadline = time.monotonic() + wait
        try:
            while len(data) < MAX_READ and time.monotonic() < deadline:
                chunk = connection.recv(MAX_READ - len(data))
                if not chunk:
                    break
                data += chunk
                head, separator, body = data.partition(b"\r\n\r\n")
                if separator:
                    match = re.search(rb"content-length:\s*(\d+)", head, re.I)
                    if not match or len(body) >= min(int(match.group(1)), MAX_READ):
                        break
        except OSError:
            pass
        return data


# --------------------------------------------------------------------------- orchestration
class DeceptionManager:
    """Relie leurres, preuves et blocage. `blocker` est injectable pour les tests."""

    def __init__(self, log: EvidenceLog, decoys: DecoyFiles | None = None, auto_block: bool = True,
                 block_private: bool = False, blocker: Callable[[str], str] | None = None,
                 notify: Callable[[str, str, str], None] | None = None) -> None:
        self.log, self.decoys = log, decoys
        self.auto_block, self.block_private = auto_block, block_private
        self.blocker = blocker or (lambda ip: block_ip(ip, block_private))
        self.notify = notify
        self.servers: list[DecoyServer] = []
        self.hits: dict[str, int] = {}
        self.blocked: set[str] = set()
        self.lock = threading.Lock()

    def start(self, ports: dict[str, int], bind: str = "0.0.0.0", **options) -> dict[str, int]:
        started = {}
        try:
            for kind, port in ports.items():
                server = DecoyServer(kind, port, self.handle_hit, self.decoys, bind=bind, **options)
                started[kind] = server.start()
                self.servers.append(server)
        except OSError:
            for server in self.servers:  # tout ou rien : pas de port laissé ouvert à moitié
                server.stop()
            self.servers.clear()
            raise
        self.log.append("leurres démarrés", "local", ", ".join(f"{k}:{p}" for k, p in started.items()))
        return started

    def stop(self) -> None:
        for server in self.servers:
            server.stop()
        self.servers.clear()
        self.log.append("leurres arrêtés", "local", "")

    def handle_hit(self, hit: Hit) -> None:
        kind = "jeton d'appât utilisé" if hit.token_file else f"sonde {hit.kind}"
        self.log.append(kind, hit.source, hit.data, port=hit.port,
                        **({"fichier_appat": hit.token_file} if hit.token_file else {}))
        with self.lock:
            self.hits[hit.source] = self.hits.get(hit.source, 0) + 1
            already = hit.source in self.blocked
            if not already and self.auto_block and is_blockable(hit.source, self.block_private):
                self.blocked.add(hit.source)  # réservé tout de suite : un seul netsh par adresse
        message = f"{hit.source} → port {hit.port} ({hit.kind})"
        if hit.token_file:
            message = f"{hit.source} a utilisé un jeton volé dans « {hit.token_file} » : ce fichier a fuité"
        blocked = False
        if self.auto_block and not already and is_blockable(hit.source, self.block_private):
            try:
                self.blocker(hit.source)
                blocked = True
                self.log.append("adresse bloquée", hit.source, "règle de pare-feu ajoutée")
            except (OSError, ValueError) as error:
                with self.lock:
                    self.blocked.discard(hit.source)
                self.log.append("blocage impossible", hit.source, str(error)[:200])
        if self.notify is not None:
            suffix = " — adresse bloquée" if blocked else ""
            level = "error" if hit.token_file else "warning"
            self.notify(level, "Piège déclenché", message + suffix)

    def check_decoy_files(self) -> list[tuple[str, str]]:
        problems = self.decoys.check() if self.decoys else []
        for name, state in problems:
            self.log.append("appât altéré", "local", f"{name} {state}")
        if problems and self.notify is not None:
            self.notify("error", "Fichier appât altéré", ", ".join(f"{n} ({s})" for n, s in problems))
        return problems
