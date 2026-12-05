"""Auto-diagnostic de Sentinelle OS : vérifie sur CE système que les fonctions clés marchent vraiment.
Lancé au démarrage via l'entrée « diagnostic » du menu, ou à la main : python3 selftest.py"""

from __future__ import annotations

import os
import socket
import sys
import tempfile
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
RESULTS: list[tuple[str, bool, str]] = []


def check(name: str):
    def wrap(function):
        try:
            detail = function()
            RESULTS.append((name, True, str(detail or "")))
        except Exception as error:  # noqa: BLE001 - on veut tout rapporter
            RESULTS.append((name, False, f"{type(error).__name__}: {error}"))
            traceback.print_exc()
        return function
    return wrap


@check("système : noyau et Python")
def _():
    return f"{os.uname().release}, Python {sys.version.split()[0]}"


@check("processus (/proc)")
def _():
    from linuxsys import default_backend
    found = default_backend().processes()
    assert len(found) > 3
    return f"{len(found)} processus"


@check("détection : fichier de test EICAR")
def _():
    import analysis_tools
    import scanner
    with tempfile.TemporaryDirectory() as folder:
        analysis_tools.create_eicar(folder)
        result = scanner.scan_paths([folder], use_cache=False)
        assert result.findings, "EICAR non détecté"
        return f"{len(result.findings)} détection(s)"


@check("quarantaine (fichier neutralisé puis restauré)")
def _():
    import quarantine
    payload = os.urandom(5000)
    assert quarantine._dpapi_transform(quarantine._dpapi_transform(payload, False), True) == payload


@check("connexions réseau (/proc/net/tcp)")
def _():
    import analysis_tools
    server = socket.socket(); server.bind(("127.0.0.1", 0)); server.listen(1)
    client = socket.create_connection(server.getsockname()); peer, _ = server.accept()
    try:
        analysis_tools.established_connections()
    finally:
        client.close(); peer.close(); server.close()


@check("audit de configuration")
def _():
    import analysis_tools
    rows = analysis_tools.security_audit()
    bad = sum(1 for r in rows if r[1] == "À CORRIGER")
    return f"{len(rows)} contrôles, {bad} à corriger"


@check("pare-feu nftables : bloquer puis débloquer une adresse")
def _():
    from sectools import deception
    ip = "93.184.216.34"
    deception.block_ip(ip)
    assert ip in deception.blocked_ips(), "règle absente"
    deception.unblock_ip(ip)
    assert ip not in deception.blocked_ips(), "règle toujours là"


@check("leurres : faux service web + jeton d'appât + journal de preuves")
def _():
    from sectools import deception
    with tempfile.TemporaryDirectory() as folder:
        log = deception.EvidenceLog(Path(folder) / "e.jsonl")
        decoys = deception.DecoyFiles(Path(folder) / "a"); decoys.create()
        token = next(iter(decoys.tokens))
        manager = deception.DeceptionManager(log, decoys, auto_block=False)
        ports = manager.start({"http": 0}, bind="127.0.0.1")
        try:
            with socket.create_connection(("127.0.0.1", ports["http"]), timeout=3) as c:
                c.sendall(f"POST /l HTTP/1.0\r\nContent-Length: {len(token) + 4}\r\n\r\nk={token}".encode())
                c.settimeout(3)
                try:
                    c.recv(100)
                except OSError:
                    pass
            time.sleep(0.5)
        finally:
            manager.stop()
        assert log.verify()[0]
        assert any("jeton" in e["kind"] for e in log.entries()), "jeton non détecté"


@check("réseau : adresse IP obtenue (DHCP)")
def _():
    out = os.popen("ip -4 -o addr show scope global").read().strip()
    assert out, "aucune adresse (pas de réseau ?)"
    return out.split()[3]


@check("scanner : refuse les cibles publiques")
def _():
    from sectools import netscan
    try:
        netscan.parse_targets("8.8.8.8")
    except netscan.ScopeError:
        return
    raise AssertionError("cible publique acceptée")


def main() -> int:
    width = max(len(name) for name, _ok, _d in RESULTS)
    failed = 0
    print("\n=== AUTO-DIAGNOSTIC SENTINELLE OS ===")
    for name, ok, detail in RESULTS:
        failed += not ok
        print(f"[{'OK' if ok else 'ÉCHEC'}] {name.ljust(width)}  {detail}")
    print(f"=== {len(RESULTS) - failed}/{len(RESULTS)} réussis ===")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
