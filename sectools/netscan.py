"""Scanner réseau LOCAL : hôtes et ports TCP de TON réseau, jamais d'Internet.

Garde-fous : seules les adresses privées (RFC 1918), loopback et lien-local sont
acceptées ; au plus 1024 hôtes et 1024 ports par analyse ; simple connexion TCP
(pas de paquets forgés, pas d'exploitation).
"""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Iterable

MAX_HOSTS = 1024
MAX_PORTS = 1024
COMMON_PORTS = (21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
                1433, 3306, 3389, 5432, 5900, 8000, 8080, 8443)
RISKY = {
    21: "FTP non chiffré", 23: "Telnet non chiffré", 135: "RPC Windows exposé",
    139: "NetBIOS exposé", 445: "SMB exposé (partage de fichiers)", 1433: "SQL Server exposé",
    3306: "MySQL exposé", 3389: "Bureau à distance exposé", 5432: "PostgreSQL exposé",
    5900: "VNC exposé",
}


class ScopeError(ValueError):
    pass


LOCAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"))


def is_local(address: ipaddress._BaseAddress) -> bool:
    """Liste blanche stricte : IPv4 privé RFC 1918, boucle locale et lien local uniquement."""
    return address.version == 4 and any(address in network for network in LOCAL_NETWORKS)


def parse_targets(spec: str) -> list[str]:
    """« 192.168.1.0/24 », « 192.168.1.5 » ou « 192.168.1.5-20 » → liste d'adresses locales."""
    text = spec.strip()
    if not text:
        raise ScopeError("indique une cible (ex. 192.168.1.0/24)")
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            if network.version != 4:
                raise ScopeError("IPv4 uniquement")
            if network.num_addresses > MAX_HOSTS + 2:
                raise ScopeError(f"réseau trop grand (max {MAX_HOSTS} hôtes)")
            addresses = [str(a) for a in (network.hosts() if network.num_addresses > 2 else network)]
        elif "-" in text:
            head, _, tail = text.rpartition("-")
            start = ipaddress.IPv4Address(head)
            end_value = int(tail) if tail.isdigit() and "." not in tail else int(ipaddress.IPv4Address(tail))
            if "." not in tail:
                if end_value > 255:
                    raise ScopeError("plage invalide")
                end_value = (int(start) & ~0xFF) | end_value
            if end_value < int(start) or end_value - int(start) >= MAX_HOSTS:
                raise ScopeError(f"plage invalide (max {MAX_HOSTS} hôtes)")
            addresses = [str(ipaddress.IPv4Address(v)) for v in range(int(start), end_value + 1)]
        else:
            addresses = [str(ipaddress.IPv4Address(text))]
    except ScopeError:
        raise
    except ValueError as error:
        raise ScopeError(f"cible invalide : {error}") from None
    for address in addresses:
        if not is_local(ipaddress.ip_address(address)):
            raise ScopeError(
                f"{address} n'est pas une adresse de réseau local : le scanner refuse les cibles publiques")
    return addresses


def parse_ports(spec: str) -> list[int]:
    spec = spec.strip().lower()
    if spec in ("", "courants", "common"):
        return list(COMMON_PORTS)
    ports: set[int] = set()
    for part in spec.replace(" ", "").split(","):
        if not part:
            continue
        try:
            if "-" in part:
                low, _, high = part.partition("-")
                low, high = int(low), int(high)
                if high - low >= MAX_PORTS:
                    raise ScopeError(f"trop de ports (max {MAX_PORTS})")
                ports.update(range(low, high + 1))
            else:
                ports.add(int(part))
        except ValueError:
            raise ScopeError(f"ports invalides : {part}") from None
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ScopeError("ports entre 1 et 65535")
    if len(ports) > MAX_PORTS:
        raise ScopeError(f"trop de ports (max {MAX_PORTS})")
    return sorted(ports)


def check_port(host: str, port: int, timeout: float = 0.6) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.settimeout(0.4)
            banner = ""
            try:
                banner = connection.recv(120).decode("latin-1", "replace").strip()
            except OSError:
                pass
            return True, "".join(c if c.isprintable() else "." for c in banner)[:80]
    except OSError:
        return False, ""


def scan(hosts: Iterable[str], ports: list[int], timeout: float = 0.6, workers: int = 64,
         progress: Callable[[int, int], None] | None = None,
         cancel: Callable[[], bool] | None = None) -> dict[str, list[tuple[int, str]]]:
    hosts = list(hosts)
    for host in hosts:  # défense en profondeur : même un appelant direct reste limité au réseau local
        if not is_local(ipaddress.ip_address(host)):
            raise ScopeError(f"{host} n'est pas une adresse locale")
    jobs = [(h, p) for h in hosts for p in ports]
    results: dict[str, list[tuple[int, str]]] = {}
    done = 0

    def probe(job: tuple[str, int]):
        if cancel is not None and cancel():
            return job, False, ""
        return (job, *check_port(job[0], job[1], timeout))

    with ThreadPoolExecutor(max_workers=max(1, min(workers, 200))) as pool:
        for (host, port), opened, banner in pool.map(probe, jobs):
            done += 1
            if opened:
                results.setdefault(host, []).append((port, banner))
            if progress is not None and done % 25 == 0:
                progress(done, len(jobs))
    return {host: sorted(items) for host, items in sorted(results.items(), key=lambda kv: ipaddress.ip_address(kv[0]))}


def advice(port: int) -> str:
    return RISKY.get(port, "")
