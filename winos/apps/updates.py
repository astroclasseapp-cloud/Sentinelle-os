"""Windows Update à la Sentinelle : vérifie les versions publiées sur GitHub Releases, télécharge l'ISO
et vérifie son SHA-256. Rien n'est jamais installé automatiquement.

Limite honnête : Sentinelle OS tourne depuis une image (ISO / disque virtuel). Une « mise à jour » =
télécharger la nouvelle image vérifiée, puis démarrer dessus (ou la remplacer dans la VM). Tes données
sur le disque de données persistant ne sont pas touchées.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import tkinter as tk
import urllib.error
import urllib.request
from pathlib import Path
from tkinter import messagebox, ttk

from .. import storage
from ..style import init_app

RELEASE_FILE = Path(os.environ.get("SENTINELLE_RELEASE_FILE", "/etc/sentinelle-release"))
UPDATE_CONFIG = Path(os.environ.get("SENTINELLE_UPDATE_CONFIG", "/etc/sentinelle/update.json"))
DOWNLOAD_DIR = Path(os.environ.get("SENTINELLE_DOWNLOADS", Path.home() / "Téléchargements"))
DEFAULT_REPO = "astroclasseapp-cloud/Sentinelle-os"
MAX_DOWNLOAD = 2 * 1024 ** 3


def parse_version(text: str) -> tuple[int, ...]:
    """'v1.3.2' → (1, 3, 2). Tout ce qui n'est pas numérique est ignoré ; vide → (0,)."""
    nums = re.findall(r"\d+", text or "")
    return tuple(int(n) for n in nums[:4]) or (0,)


def is_newer(remote: str, local: str) -> bool:
    return parse_version(remote) > parse_version(local)


def current_version() -> str:
    try:
        return RELEASE_FILE.read_text(encoding="utf-8").strip() or "1.3"
    except OSError:
        return "1.3"


def configured_repo() -> str:
    try:
        repo = json.loads(UPDATE_CONFIG.read_text(encoding="utf-8")).get("repo", DEFAULT_REPO)
    except (OSError, ValueError, AttributeError):
        repo = DEFAULT_REPO
    return repo if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", str(repo)) else DEFAULT_REPO


def fetch_latest(repo: str, timeout: float = 10) -> dict:
    """Dernière release publique. Lève OSError (réseau, dépôt privé/introuvable)."""
    request = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest",
                                     headers={"Accept": "application/vnd.github+json", "User-Agent": "sentinelle-os-updater"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read(2_000_000).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise OSError("Aucune release publique trouvée (dépôt privé ou aucune version publiée)." if exc.code == 404 else f"GitHub a répondu {exc.code}.") from exc
    except (urllib.error.URLError, ValueError, TimeoutError) as exc:
        raise OSError(f"Impossible de contacter GitHub : {exc}") from exc
    if not isinstance(data, dict):
        raise OSError("Réponse inattendue de GitHub.")
    return data


def pick_assets(release: dict) -> tuple[dict | None, dict | None]:
    """(iso, fichier SHA256SUMS) parmi les fichiers de la release ; URLs limitées à https://github.com."""
    iso = sums = None
    for asset in release.get("assets", []) or []:
        name = str(asset.get("name", ""))
        url = str(asset.get("browser_download_url", ""))
        if not url.startswith("https://github.com/"):
            continue
        if name.lower().endswith(".iso") and iso is None:
            iso = asset
        elif "sha256" in name.lower() and sums is None:
            sums = asset
    return iso, sums


def expected_hash(sums_text: str, filename: str) -> str | None:
    for line in sums_text.splitlines():
        match = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$", line)
        if match and Path(match.group(2)).name == filename:
            return match.group(1).lower()
    return None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def download(url: str, target: Path, progress=None) -> None:
    if not url.startswith("https://"):
        raise OSError("Seul HTTPS est accepté.")
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_suffix(target.suffix + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "sentinelle-os-updater"})
    got = 0
    with urllib.request.urlopen(request, timeout=30) as response, temp.open("wb") as out:
        total = int(response.headers.get("Content-Length") or 0)
        if total > MAX_DOWNLOAD:
            raise OSError("Fichier trop gros.")
        for block in iter(lambda: response.read(1 << 18), b""):
            got += len(block)
            if got > MAX_DOWNLOAD:
                raise OSError("Fichier trop gros.")
            out.write(block)
            if progress:
                progress(got, total)
    temp.replace(target)


def pick_system_asset(release: dict) -> dict | None:
    """Image du système seul (system.squashfs) : c'est elle qui sert à la mise à jour en place sur le disque de données."""
    for asset in release.get("assets", []) or []:
        name = str(asset.get("name", "")).lower()
        if name.endswith(".squashfs") and str(asset.get("browser_download_url", "")).startswith("https://github.com/"):
            return asset
    return None


def stage_update(downloaded: Path, version: str, data_dir: Path) -> None:
    """Installe une image déjà vérifiée : l'initramfs la prendra au prochain démarrage (marqueur « ready » écrit en dernier, donc jamais d'image à moitié copiée)."""
    folder = data_dir / "update"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "ready").unlink(missing_ok=True)
    (folder / "trial").unlink(missing_ok=True)
    downloaded.replace(folder / "system.squashfs")
    (folder / "version").write_text(version + "\n")
    (folder / "ready").write_text("1\n")


def pending_version(data_dir: Path) -> str:
    folder = data_dir / "update"
    if (folder / "ready").exists() and (folder / "system.squashfs").exists():
        try:
            return (folder / "version").read_text().strip()
        except OSError:
            return "?"
    return ""


class Updates:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Mises à jour")
        self.c = self.theme.colors
        self.root.geometry("620x440")
        self.repo = configured_repo()
        tk.Label(self.root, text="Mise à jour de Sentinelle OS", bg=self.c["bg"], fg=self.c["text"], font=self.theme.fonts["big"]).pack(anchor="w", padx=24, pady=(24, 4))
        self.status = tk.Label(self.root, text=f"Version installée : {current_version()}", bg=self.c["bg"], fg=self.c["sub"], anchor="w", justify="left", wraplength=560)
        self.status.pack(fill="x", padx=24)
        self.notes = tk.Text(self.root, height=9, bg=self.c["surface"], fg=self.c["text"], relief="flat", wrap="word")
        self.notes.pack(fill="both", expand=True, padx=24, pady=14)
        self.bar = ttk.Progressbar(self.root, maximum=100)
        self.bar.pack(fill="x", padx=24)
        row = ttk.Frame(self.root)
        row.pack(fill="x", padx=24, pady=14)
        self.check_btn = ttk.Button(row, text="Rechercher des mises à jour", style="Accent.TButton", command=self.check)
        self.check_btn.pack(side="left")
        self.dl_btn = ttk.Button(row, text="Télécharger et installer", command=self.download, state="disabled")
        self.dl_btn.pack(side="left", padx=8)
        self.restart_btn = ttk.Button(row, text="Redémarrer pour appliquer", command=self.restart)
        self.iso = self.sums = self.system = None
        self.tag = ""
        waiting = pending_version(storage.DATA_DIR)
        if waiting:
            self.status.configure(text=f"Version installée : {current_version()} — la version {waiting} est prête, redémarre pour l'appliquer.")
            self.restart_btn.pack(side="left", padx=8)

    def _ui(self, fn) -> None:
        self.root.after(0, fn)

    def check(self) -> None:
        self.check_btn.configure(state="disabled")
        self.status.configure(text="Recherche en cours…")
        threading.Thread(target=self._check, daemon=True).start()

    def _check(self) -> None:
        try:
            release = fetch_latest(self.repo)
        except OSError as exc:
            self._ui(lambda: (self.status.configure(text=str(exc)), self.check_btn.configure(state="normal")))
            return
        tag = str(release.get("tag_name", ""))
        newer = is_newer(tag, current_version())
        iso, sums = pick_assets(release)
        system = pick_system_asset(release)

        def show() -> None:
            self.check_btn.configure(state="normal")
            self.notes.delete("1.0", "end")
            self.notes.insert("1.0", str(release.get("body") or "")[:4000])
            if not newer:
                self.status.configure(text=f"Tu es à jour (version {current_version()}).")
            elif iso is None and system is None:
                self.status.configure(text=f"Version {tag} disponible, mais sans image .iso dans la release.")
            else:
                self.iso, self.sums, self.system, self.tag = iso, sums, system, tag
                self.status.configure(text=f"Nouvelle version disponible : {tag}")
                self.dl_btn.configure(state="normal")
        self._ui(show)

    def download(self) -> None:
        if self.iso is None and self.system is None:
            return
        self.dl_btn.configure(state="disabled")
        threading.Thread(target=self._download, daemon=True).start()

    def restart(self) -> None:
        if messagebox.askyesno("Mises à jour", "Redémarrer maintenant pour appliquer la mise à jour ?\nEnregistre tes documents d'abord."):
            try:
                Path("/run/sentinelle-action").write_text("reboot\n")
            except OSError:
                pass
            import subprocess
            subprocess.Popen(["pkill", "-TERM", "-f", "Xorg"])

    def _download(self) -> None:
        if self.system is not None and storage.is_persistent():
            self._install_in_place()
            return
        try:
            name = Path(str(self.iso["name"])).name
            target = DOWNLOAD_DIR / name
            wanted = None
            if self.sums:
                with urllib.request.urlopen(urllib.request.Request(self.sums["browser_download_url"], headers={"User-Agent": "sentinelle-os-updater"}), timeout=20) as r:
                    wanted = expected_hash(r.read(200_000).decode("utf-8", "replace"), name)
            if wanted is None:
                raise OSError("Pas de somme SHA-256 publiée : téléchargement refusé par sécurité.")
            download(str(self.iso["browser_download_url"]), target, lambda got, total: self._ui(lambda: self.bar.configure(value=100 * got / total if total else 0)))
            if sha256_file(target) != wanted:
                target.unlink()
                raise OSError("SHA-256 différent : fichier supprimé.")
            message = f"Image vérifiée enregistrée :\n{target}\n\nDémarre dessus (ou remplace l'ISO de ta VM) pour passer en {self.tag}."
            self._ui(lambda: (self.status.configure(text="Téléchargement vérifié ✔"), messagebox.showinfo("Mises à jour", message)))
        except OSError as exc:
            self._ui(lambda: (self.status.configure(text=f"Échec : {exc}"), self.dl_btn.configure(state="normal")))


    def _install_in_place(self) -> None:
        """Télécharge system.squashfs, vérifie son SHA-256, puis le met en place sur le disque de données."""
        try:
            name = "system.squashfs"
            size = int(self.system.get("size") or 0)
            if size and storage.free_space() < int(size * 1.3):
                raise OSError("Pas assez de place sur le disque de données (il faut environ 1,3 fois la taille de l'image).")
            if not self.sums:
                raise OSError("Pas de somme SHA-256 publiée : installation refusée par sécurité.")
            with urllib.request.urlopen(urllib.request.Request(self.sums["browser_download_url"], headers={"User-Agent": "sentinelle-os-updater"}), timeout=20) as r:
                wanted = expected_hash(r.read(200_000).decode("utf-8", "replace"), name)
            if wanted is None:
                raise OSError("La somme SHA-256 de system.squashfs est absente de la release.")
            staging = storage.DATA_DIR / "update" / "system.new"
            download(str(self.system["browser_download_url"]), staging, lambda got, total: self._ui(lambda: self.bar.configure(value=100 * got / total if total else 0)))
            if sha256_file(staging) != wanted:
                staging.unlink()
                raise OSError("SHA-256 différent : image supprimée, rien n'a été installé.")
            stage_update(staging, self.tag, storage.DATA_DIR)
            self._ui(lambda: (self.status.configure(text=f"Version {self.tag} installée ✔ — redémarre pour l'appliquer."), self.restart_btn.pack(side="left", padx=8)))
        except OSError as exc:
            self._ui(lambda: (self.status.configure(text=f"Échec : {exc}"), self.dl_btn.configure(state="normal")))


def run(arg: str = "") -> None:
    Updates().root.mainloop()
