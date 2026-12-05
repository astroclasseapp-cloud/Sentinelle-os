"""Read-only Authenticode status lookup via Windows PowerShell."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AuthenticodeResult:
    status: str
    message: str
    signer: str
    thumbprint: str


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$signature = Get-AuthenticodeSignature -LiteralPath $env:SENTINELLE_AUTH_PATH
$signer = ''
$thumbprint = ''
if ($null -ne $signature.SignerCertificate) {
    $signer = $signature.SignerCertificate.Subject
    $thumbprint = $signature.SignerCertificate.Thumbprint
}
[pscustomobject]@{
    Status = [string]$signature.Status
    Message = [string]$signature.StatusMessage
    Signer = [string]$signer
    Thumbprint = [string]$thumbprint
} | ConvertTo-Json -Compress
"""


def verify_authenticode(
    path: str | os.PathLike[str], timeout_seconds: int = 20
) -> AuthenticodeResult:
    if os.name != "nt":
        raise OSError("La vérification Authenticode nécessite Windows.")
    target = Path(path).expanduser().resolve(strict=True)
    if not target.is_file():
        raise ValueError("La vérification Authenticode attend un fichier.")
    powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
    if powershell is None:
        raise FileNotFoundError("PowerShell n'a pas été trouvé.")
    environment = os.environ.copy()
    environment["SENTINELLE_AUTH_PATH"] = str(target)
    result = subprocess.run(
        [
            powershell,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            _POWERSHELL_SCRIPT,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
        check=False,
        env=environment,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode:
        raise OSError(result.stderr.strip() or "PowerShell n'a pas pu vérifier la signature.")
    output = next(
        (line for line in reversed(result.stdout.splitlines()) if line.strip()),
        "",
    )
    try:
        value = json.loads(output)
    except json.JSONDecodeError as error:
        raise OSError("PowerShell a retourné un résultat Authenticode invalide.") from error
    if not isinstance(value, dict) or not isinstance(value.get("Status"), str):
        raise OSError("La réponse Authenticode ne contient pas de statut.")
    return AuthenticodeResult(
        value["Status"],
        str(value.get("Message", "")),
        str(value.get("Signer", "")),
        str(value.get("Thumbprint", "")),
    )
