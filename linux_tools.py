"""Versions Linux des fonctions de analysis_tools (connexions, blocage réseau, audit de configuration)."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import shutil
import subprocess
from pathlib import Path

TABLE = ("inet", "sentinelle")
COMMENT_PREFIX = "sentinelle blocage "


def _nft(*args: str, check: bool = True) -> str:
    if not shutil.which("nft"):
        raise OSError("nftables (commande nft) est introuvable.")
    done = subprocess.run(["nft", *args], capture_output=True, text=True, errors="replace", timeout=20, check=False)
    if check and done.returncode != 0:
        raise OSError((done.stderr or "nft a échoué").strip()[:300])
    return done.stdout


def _ensure_chain() -> None:
    _nft("add", "table", *TABLE)
    _nft("add", "chain", *TABLE, "output", "{ type filter hook output priority 0 ; }")


# --- connexions --------------------------------------------------------------------------------------
def _hex_address(text: str, ipv6: bool) -> str:
    host, _, port = text.partition(":")
    if ipv6:
        raw = bytes.fromhex(host)
        packed = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        address = str(ipaddress.IPv6Address(packed))
    else:
        address = str(ipaddress.IPv4Address(bytes.fromhex(host)[::-1]))
    return f"{address}:{int(port, 16)}"


def parse_net_tcp(text: str, ipv6: bool = False) -> dict[str, str]:
    """Contenu de /proc/net/tcp[6] → {inode: adresse distante} pour les connexions ESTABLISHED."""
    found: dict[str, str] = {}
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10 or parts[3] != "01":
            continue
        try:
            found[parts[9]] = _hex_address(parts[2], ipv6)
        except (ValueError, IndexError):
            continue
    return found


def established_connections() -> dict[int, list[str]]:
    sockets: dict[str, str] = {}
    for name, ipv6 in (("tcp", False), ("tcp6", True)):
        try:
            sockets.update(parse_net_tcp(Path(f"/proc/net/{name}").read_text(), ipv6))
        except OSError:
            continue
    found: dict[int, list[str]] = {}
    if not sockets:
        return found
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            for descriptor in os.listdir(f"/proc/{entry}/fd"):
                try:
                    target = os.readlink(f"/proc/{entry}/fd/{descriptor}")
                except OSError:
                    continue
                if target.startswith("socket:["):
                    remote = sockets.get(target[8:-1])
                    if remote and not remote.startswith(("127.", "::1")):
                        found.setdefault(int(entry), []).append(remote)
        except OSError:
            continue
    return found


# --- blocage réseau --------------------------------------------------------------------------------------
def _rule_name(path: str) -> str:
    return COMMENT_PREFIX + hashlib.sha256(path.encode()).hexdigest()[:12]


def block_program(path: str) -> str:
    """Linux ne sait pas filtrer par programme : on bloque en sortie les adresses auxquelles le programme est
    connecté en ce moment (et celles-ci seulement), et on le dit clairement."""
    resolved = os.path.realpath(path)
    addresses: set[str] = set()
    for pid, remotes in established_connections().items():
        try:
            if os.path.realpath(os.readlink(f"/proc/{pid}/exe")) != resolved:
                continue
        except OSError:
            continue
        for remote in remotes:
            addresses.add(remote.rsplit(":", 1)[0].strip("[]"))
    if not addresses:
        raise OSError("Ce programme n'a aucune connexion externe à bloquer en ce moment.")
    _ensure_chain()
    name = _rule_name(resolved)
    for address in sorted(addresses):
        family = "ip6" if ipaddress.ip_address(address).version == 6 else "ip"
        _nft("add", "rule", *TABLE, "output", family, "daddr", address, "drop", "comment", f'"{name}"')
    return name


def unblock_program(path: str) -> None:
    _remove_rules(_rule_name(os.path.realpath(path)))


def _handles(prefix: str) -> list[tuple[str, str]]:
    found = []
    for line in _nft("-a", "list", "chain", *TABLE, "output", check=False).splitlines():
        if f'comment "{prefix}' in line and "# handle" in line:
            found.append((line.split('comment "', 1)[1].split('"', 1)[0], line.rsplit("handle", 1)[1].strip()))
    return found


def _remove_rules(prefix: str) -> None:
    for _comment, handle in _handles(prefix):
        _nft("delete", "rule", *TABLE, "output", "handle", handle)


def blocked_programs() -> list[str]:
    rules = _handles(COMMENT_PREFIX)
    return [f"{comment} (règle {handle})" for comment, handle in rules] or ["Aucun programme bloqué."]


def unblock_all() -> list[str]:
    _remove_rules(COMMENT_PREFIX)
    return ["Toutes les règles de blocage créées par Sentinelle sont supprimées."]


# --- audit de configuration ----------------------------------------------------------------------------------
def _sysctl(name: str) -> str | None:
    try:
        return Path("/proc/sys", *name.split(".")).read_text().strip()
    except OSError:
        return None


def _sshd_option(name: str) -> str | None:
    value = None
    for path in [Path("/etc/ssh/sshd_config"), *sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf"))]:
        try:
            for line in path.read_text(errors="replace").splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2 and parts[0].lower() == name.lower() and not line.lstrip().startswith("#"):
                    value = parts[1].strip().lower()
        except OSError:
            continue
    return value


def audit_rows() -> list[tuple[str, bool | None, str]]:
    rows: list[tuple[str, bool | None, str]] = []
    aslr = _sysctl("kernel.randomize_va_space")
    rows.append(("Aléa d'adresses mémoire (ASLR)", None if aslr is None else aslr == "2", "sysctl kernel.randomize_va_space=2"))
    kptr = _sysctl("kernel.kptr_restrict")
    rows.append(("Adresses du noyau masquées", None if kptr is None else kptr != "0", "sysctl kernel.kptr_restrict=1"))
    dmesg = _sysctl("kernel.dmesg_restrict")
    rows.append(("Journal du noyau réservé à root", None if dmesg is None else dmesg == "1", "sysctl kernel.dmesg_restrict=1"))
    syn = _sysctl("net.ipv4.tcp_syncookies")
    rows.append(("Protection SYN flood", None if syn is None else syn == "1", "sysctl net.ipv4.tcp_syncookies=1"))
    forward = _sysctl("net.ipv4.ip_forward")
    rows.append(("Pas de routage IP involontaire", None if forward is None else forward == "0", "sysctl net.ipv4.ip_forward=0"))
    redirects = _sysctl("net.ipv4.conf.all.accept_redirects")
    rows.append(("Redirections ICMP refusées", None if redirects is None else redirects == "0", "sysctl net.ipv4.conf.all.accept_redirects=0"))
    if shutil.which("nft"):
        try:
            rules = _nft("list", "ruleset", check=False)
            rows.append(("Pare-feu nftables avec des règles", bool(rules.strip()) if os.geteuid() == 0 else None,
                         "Ajoute des règles nftables (ou ufw) ; la lecture demande root"))
        except OSError:
            rows.append(("Pare-feu nftables avec des règles", None, "État illisible"))
    else:
        rows.append(("Pare-feu nftables disponible", False, "Installe nftables"))
    root_login = _sshd_option("PermitRootLogin")
    rows.append(("SSH : connexion root interdite", None if not Path("/etc/ssh/sshd_config").exists() else root_login in ("no", "prohibit-password", "without-password"),
                 "PermitRootLogin no dans /etc/ssh/sshd_config"))
    password_auth = _sshd_option("PasswordAuthentication")
    rows.append(("SSH : mot de passe désactivé (clés seulement)", None if not Path("/etc/ssh/sshd_config").exists() else password_auth == "no",
                 "PasswordAuthentication no"))
    try:
        shadow_open = any(line.split(":")[1] == "" for line in Path("/etc/shadow").read_text().splitlines() if line.count(":") > 1)
        rows.append(("Aucun compte sans mot de passe", not shadow_open, "Définis un mot de passe ou verrouille le compte (passwd -l)"))
    except OSError:
        rows.append(("Aucun compte sans mot de passe", None, "La lecture demande root"))
    try:
        mode = os.stat("/etc/passwd").st_mode
        rows.append(("/etc/passwd non modifiable par tous", not mode & 0o022, "chmod 644 /etc/passwd"))
    except OSError:
        pass
    return rows


def security_audit() -> list[tuple[str, str, str]]:
    result = []
    for name, ok, advice in audit_rows():
        state = "INCONNU" if ok is None else ("OK" if ok else "À CORRIGER")
        result.append((name, state, "" if state == "OK" else advice))
    return result


# --- Defender n'existe pas ici -------------------------------------------------------------------------------
def defender_realtime_enabled() -> bool | None:
    return None


def enable_defender_realtime() -> str:
    raise OSError("Microsoft Defender n'existe pas sous Linux.")


def update_defender() -> str:
    raise OSError("Microsoft Defender n'existe pas sous Linux.")
