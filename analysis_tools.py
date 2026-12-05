"""Outils d'examen d'un fichier, audit de sécurité et règles de pare-feu."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from deep_analysis import entropy
from winsys import powershell, run_command

FIREWALL_PREFIX = "Sentinelle blocage "
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
                "smss.exe", "wininit.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe",
                "explorer.exe", "runtimebroker.exe", "spoolsv.exe"}


def location_risks(image: str, name: str = "") -> list[str]:
    """Indices tirés de l'emplacement et du nom d'un programme (à vérifier, pas une preuve)."""
    if not image:
        return []
    path = image.replace("/", "\\").lower()
    name = (name or path.rsplit("\\", 1)[-1]).lower()
    windows = os.environ.get("SystemRoot", r"C:\Windows").lower().rstrip("\\")
    risks = []
    if name in SYSTEM_NAMES and not path.startswith(windows + "\\"):
        risks.append("IMPOSTEUR : nom système hors du dossier Windows")
    if "\\appdata\\local\\temp\\" in path or path.startswith(windows + "\\temp\\"):
        risks.append("lancé depuis un dossier temporaire")
    if "\\downloads\\" in path:
        risks.append("lancé depuis Téléchargements")
    if "\\users\\public\\" in path:
        risks.append("lancé depuis le dossier Public")
    if re.search(r"\.(pdf|docx?|jpe?g|png|txt)\.(exe|scr|com|bat|cmd)", path):
        risks.append("double extension")
    return risks


def command_risks(command: str) -> list[str]:
    text = command.lower()
    checks = (
        (r"-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}", "PowerShell encodé"),
        (r"-w(indowstyle)?\s+hidden", "fenêtre cachée"),
        (r"https?://", "adresse Internet dans la commande"),
        (r"mshta|wscript|cscript", "interpréteur de scripts"),
        (r"\\appdata\\|\\temp\\|\\users\\public\\", "dossier modifiable sans droits"),
    )
    return [label for pattern, label in checks if re.search(pattern, text)]


def file_report(path: str | os.PathLike[str]) -> list[str]:
    file = Path(path)
    size = file.stat().st_size
    digest = hashlib.sha256()
    with file.open("rb") as stream:
        sample = stream.read(1024 * 1024)
        digest.update(sample)
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    kinds = ((b"MZ", "programme Windows"), (b"PK\x03\x04", "archive ZIP / Office"),
             (b"%PDF", "PDF"), (b"\x89PNG", "image PNG"), (b"\xff\xd8\xff", "image JPEG"),
             (b"Rar!", "archive RAR"), (b"7z\xbc\xaf", "archive 7z"),
             (b"\xd0\xcf\x11\xe0", "ancien document Office / MSI"))
    kind = next((label for magic, label in kinds if sample.startswith(magic)), "inconnu / texte")
    level = entropy(sample[:262144])
    return [
        f"Fichier  : {file}",
        f"Taille   : {size:,} octets",
        f"Contenu  : {kind}",
        f"Entropie : {level:.2f} / 8" + ("  (compressé ou chiffré)" if level > 7.2 else ""),
        f"SHA-256  : {digest.hexdigest()}",
    ]


def extract_strings(path: str | os.PathLike[str], limit: int = 600) -> list[str]:
    """Textes lisibles (ASCII et UTF-16) des 4 premiers Mio ; adresses en tête."""
    with open(path, "rb") as stream:
        data = stream.read(4 * 1024 * 1024)
    found = [m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{6,200}", data)]
    found += [m.decode("utf-16-le") for m in re.findall(rb"(?:[\x20-\x7e]\0){6,200}", data)]
    unique = list(dict.fromkeys(found))
    interesting = [t for t in unique if re.search(
        r"https?://|\b\d{1,3}(\.\d{1,3}){3}\b|HKEY_|CurrentVersion|powershell|cmd\.exe", t, re.I
    )]
    lines = ["== Éléments intéressants"] + (interesting[:150] or ["(aucun)"])
    lines += ["", "== Autres textes"] + [t for t in unique if t not in interesting][:limit]
    return lines


def create_eicar(folder: str | os.PathLike[str]) -> Path:
    """Fichier de test standard et inoffensif, pour vérifier la protection sans vrai virus."""
    target = Path(folder) / "eicar_test.com"
    with target.open("x", encoding="ascii") as stream:
        stream.write(EICAR)
    return target


# --- pare-feu --------------------------------------------------------------
def _rule_name(path: str) -> str:
    return FIREWALL_PREFIX + hashlib.sha256(os.path.normcase(path).encode()).hexdigest()[:12]


def block_program(path: str) -> str:
    name = _rule_name(path)
    try:
        for direction in ("Outbound", "Inbound"):
            powershell(
                "New-NetFirewallRule -DisplayName $env:SENTINELLE_ARG0 -Direction "
                f"{direction} -Program $env:SENTINELLE_ARG1 -Action Block -ErrorAction Stop | Out-Null",
                name, path,
            )
    except (OSError, FileNotFoundError):
        try:  # pas de règle orpheline : on retire ce qui a pu être créé
            unblock_program(path)
        except OSError:
            pass
        raise
    return name


def unblock_program(path: str) -> None:
    powershell(
        "Get-NetFirewallRule -DisplayName $env:SENTINELLE_ARG0 -ErrorAction SilentlyContinue | "
        "Remove-NetFirewallRule -ErrorAction Stop",
        _rule_name(path),
    )


def blocked_programs() -> list[str]:
    output = powershell(
        "Get-NetFirewallRule -DisplayName 'Sentinelle blocage *' -ErrorAction SilentlyContinue | "
        "ForEach-Object { $f = $_ | Get-NetFirewallApplicationFilter; "
        "\"$($_.DisplayName) | $($_.Direction) | $($f.Program)\" }"
    )
    return [line for line in output.splitlines() if line.strip()] or ["Aucun programme bloqué."]


def unblock_all() -> list[str]:
    powershell(
        "Get-NetFirewallRule -DisplayName 'Sentinelle blocage *' -ErrorAction SilentlyContinue | "
        "Remove-NetFirewallRule -ErrorAction Stop"
    )
    return ["Toutes les règles de blocage créées par Sentinelle sont supprimées."]


# --- audit et réparations ----------------------------------------------------
_AUDIT = r"""
function line($name, $ok, $advice) { "$name|$ok|$advice" }
try { $m = Get-MpComputerStatus -ErrorAction Stop
  line 'Antivirus Defender' $m.AntivirusEnabled 'Active-le dans Sécurité Windows'
  line 'Protection en temps réel' $m.RealTimeProtectionEnabled 'Active-la dans Sécurité Windows'
  line 'Protection contre les falsifications' $m.IsTamperProtected 'Active-la dans Sécurité Windows'
  line 'Signatures de moins de 3 jours' ($m.AntivirusSignatureAge -le 3) 'Bouton : mettre à jour Defender'
} catch { line 'Defender' '?' 'État illisible' }
try { Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
  line "Pare-feu $($_.Name)" ($_.Enabled -eq 'True') 'Active le pare-feu Windows' } } catch { line 'Pare-feu' '?' 'État illisible' }
$p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
line 'Contrôle de compte (UAC)' ($p.EnableLUA -ne 0) 'Réactive l UAC'
$r = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
line 'Bureau à distance désactivé' ($r.fDenyTSConnections -ne 0) 'Désactive-le si tu ne t en sers pas'
$s = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction SilentlyContinue
line 'Ancien partage SMB1 non forcé' ($s.SMB1 -ne 1) 'Désactive SMB1'
$e = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -ErrorAction SilentlyContinue
line 'Extensions de fichiers visibles' ($e.HideFileExt -eq 0) 'Bouton : afficher les extensions'
$g = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and $_.SID -like '*-501' }
line 'Compte invité désactivé' (-not $g) 'Désactive le compte invité'
try { line 'Démarrage sécurisé (Secure Boot)' (Confirm-SecureBootUEFI -ErrorAction Stop) 'À activer dans le BIOS' } catch { line 'Démarrage sécurisé (Secure Boot)' '?' 'Nécessite les droits administrateur' }
"""


def parse_audit(output: str) -> list[tuple[str, str, str]]:
    rows = []
    for raw in output.splitlines():
        parts = raw.split("|", 2)
        if len(parts) != 3:
            continue
        name, value, advice = parts
        state = {"True": "OK", "False": "À CORRIGER"}.get(value.strip(), "INCONNU")
        rows.append((name, state, "" if state == "OK" else advice))
    return rows


def security_audit() -> list[tuple[str, str, str]]:
    return parse_audit(powershell(_AUDIT))


def show_extensions() -> str:
    powershell(
        "Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' "
        "-Name HideFileExt -Value 0 -ErrorAction Stop"
    )
    return "Extensions affichées (rouvre l'Explorateur de fichiers)."


def update_defender() -> str:
    powershell("Update-MpSignature -ErrorAction Stop")
    return "Signatures Microsoft Defender à jour."


def defender_offline_scan() -> str:
    powershell("Start-MpWDOScan -ErrorAction Stop")
    return "Analyse hors ligne demandée : Windows va redémarrer."


def flush_dns() -> str:
    run_command(["ipconfig.exe", "/flushdns"])
    return "Cache DNS vidé."


def established_connections() -> dict[int, list[str]]:
    """Connexions TCP établies, par numéro de processus."""
    found: dict[int, list[str]] = {}
    try:
        outputs = [run_command(["netstat.exe", "-ano", "-p", protocol])
                   for protocol in ("TCP", "TCPv6")]
    except OSError:
        return found
    for output in outputs:
        for line in output.splitlines():
            parts = line.split()
            if (len(parts) == 5 and parts[0] == "TCP" and parts[3] == "ESTABLISHED"
                    and parts[4].isdigit()):
                found.setdefault(int(parts[4]), []).append(parts[2])
    return found


def defender_realtime_enabled() -> bool | None:
    try:
        output = powershell("(Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled")
    except (OSError, FileNotFoundError):
        return None
    return {"true": True, "false": False}.get(output.strip().lower())


def enable_defender_realtime() -> str:
    powershell("Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop")
    return "Protection en temps réel de Defender réactivée."


if os.name != "nt":  # Linux : les mêmes noms, implémentés avec /proc, nftables et sysctl
    import linux_tools as _linux

    for _name in ("established_connections", "block_program", "unblock_program", "blocked_programs",
                  "unblock_all", "security_audit", "defender_realtime_enabled", "enable_defender_realtime",
                  "update_defender"):
        globals()[_name] = getattr(_linux, _name)
