"""Stockage persistant de Sentinelle OS.

Le système s'exécute en mémoire vive ; sans disque de données, tout ce qui est installé ou modifié disparaît à l'extinction.
Un disque (ou une partition) ext4 d'étiquette « SNDATA » est détecté par l'initramfs au démarrage : il reçoit alors les fichiers,
programmes, réglages et les mises à jour téléchargées. Ce module liste les disques, prépare un disque de données et gère
la réinitialisation. Les fonctions de lecture sont pures pour être testables ; seules `format_disk` et `request_reset` écrivent.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

LABEL = "SNDATA"
DATA_DIR = Path(os.environ.get("SENTINELLE_DATA", "/run/data"))
MIN_SIZE = 4 * 1024**3  # 4 Go : le système mis à jour (~1,3 Go) + programmes + fichiers


@dataclass(frozen=True)
class Disk:
    path: str
    size: int
    model: str
    removable: bool
    mounted: bool
    label: str
    fstype: str

    @property
    def human_size(self) -> str:
        value = float(self.size)
        for unit in ("o", "Ko", "Mo", "Go", "To"):
            if value < 1024 or unit == "To":
                return f"{value:.0f} {unit}" if unit == "o" else f"{value:.1f} {unit}"
            value /= 1024
        return ""

    @property
    def usable(self) -> bool:
        """Un disque est proposé s'il est assez grand, ne porte aucun point de montage (donc pas le support de démarrage) et n'a pas de système de fichiers d'un autre usage."""
        return self.label == LABEL or (self.size >= MIN_SIZE and not self.mounted and self.fstype in ("", "ext4"))


def parse_lsblk(text: str) -> list[Disk]:
    """Disques entiers vus par `lsblk -J -b`. Un disque est « monté » si lui ou l'une de ses partitions l'est."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    disks: list[Disk] = []
    for node in data.get("blockdevices", []):
        if node.get("type") != "disk" or not node.get("size"):
            continue

        def mounted(entry: dict) -> bool:
            if any(mp for mp in (entry.get("mountpoints") or []) if mp):
                return True
            return any(mounted(child) for child in entry.get("children") or [])

        def labels(entry: dict) -> list[str]:
            found = [entry.get("label") or ""]
            for child in entry.get("children") or []:
                found += labels(child)
            return found

        label = LABEL if LABEL in labels(node) else (node.get("label") or "")
        disks.append(Disk(path=node.get("path") or f"/dev/{node.get('name')}", size=int(node["size"]), model=(node.get("model") or "").strip(),
                          removable=bool(node.get("rm")), mounted=mounted(node), label=label,
                          fstype=node.get("fstype") or ("" if not node.get("children") else "partitions")))
    return disks


def list_disks() -> list[Disk]:
    try:
        out = subprocess.run(["lsblk", "-J", "-b", "-o", "NAME,PATH,SIZE,TYPE,LABEL,FSTYPE,MOUNTPOINTS,RM,MODEL"],
                             capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_lsblk(out.stdout)


def is_persistent() -> bool:
    """Vrai si le disque de données est monté (initramfs : /run/data)."""
    return (DATA_DIR / "overlay").is_dir()


def free_space(path: Path | None = None) -> int:
    try:
        stat = os.statvfs(path or DATA_DIR)
    except OSError:
        return 0
    return stat.f_bavail * stat.f_frsize


def check_formattable(disk: Disk) -> str | None:
    """Message d'erreur si on ne doit pas formater ce disque, sinon None."""
    if disk.mounted:
        return "Ce disque est utilisé par le système (support de démarrage ou partition montée)."
    if disk.size < MIN_SIZE:
        return "Ce disque est trop petit : il faut au moins 4 Go."
    if disk.fstype == "partitions":
        return "Ce disque contient déjà des partitions : supprimez-les d'abord pour éviter de perdre des données."
    if disk.fstype not in ("", "ext4") and disk.label != LABEL:
        return f"Ce disque contient déjà un système de fichiers ({disk.fstype}) : il ne sera pas effacé automatiquement."
    return None


def format_disk(disk: Disk, runner=subprocess.run) -> str | None:
    """Crée le système de fichiers ext4 « SNDATA » sur un disque vide. Renvoie un message d'erreur, ou None si tout s'est bien passé."""
    problem = check_formattable(disk)
    if problem:
        return problem
    if not disk.path.startswith("/dev/") or ".." in disk.path:
        return "Chemin de disque invalide."
    try:
        result = runner(["mkfs.ext4", "-F", "-L", LABEL, "-E", "lazy_itable_init=1", disk.path], capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"mkfs.ext4 a échoué : {exc}"
    if result.returncode != 0:
        return (result.stderr or result.stdout or "mkfs.ext4 a échoué").strip()[-300:]
    return None


def request_reset() -> bool:
    """Au prochain démarrage, l'initramfs efface les programmes et réglages (la version du système et les fichiers de /root/Documents ne sont pas conservés)."""
    try:
        (DATA_DIR / "overlay" / "reset").write_text("1")
        return True
    except OSError:
        return False
