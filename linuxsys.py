"""Équivalent Linux de winsys.WindowsBackend : processus (/proc), démarrage automatique
(XDG autostart + systemd), droits. Même interface, remplaçable par un faux dans les tests."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

from winsys import PersistenceEntry, ProcessInfo

PROC = Path("/proc")


def _run(command: list[str], timeout: int = 20) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise OSError(f"{command[0]} : {error}") from error
    if done.returncode != 0:
        raise OSError((done.stderr or done.stdout or f"{command[0]} a échoué").strip()[:300])
    return done.stdout


def parse_stat(text: str) -> tuple[str, int, int]:
    """/proc/PID/stat → (nom, ppid, début en ticks). Le nom peut contenir espaces et parenthèses."""
    start, end = text.find("("), text.rfind(")")
    name = text[start + 1:end]
    fields = text[end + 2:].split()
    return name, int(fields[1]), int(fields[19])


class LinuxBackend:
    command_lines_error = ""

    # --- processus ---------------------------------------------------------------------------
    def _read_process(self, pid: int, with_command: bool = False) -> ProcessInfo | None:
        base = PROC / str(pid)
        try:
            name, parent, started = parse_stat((base / "stat").read_text(errors="replace"))
        except (OSError, ValueError, IndexError):
            return None
        try:
            image = os.readlink(base / "exe")
        except OSError:
            image = ""
        command = ""
        if with_command:
            try:
                command = (base / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
            except OSError:
                pass
        return ProcessInfo(pid, parent, name, image, command, started)

    def processes(self) -> list[ProcessInfo]:
        found = []
        for entry in os.listdir(PROC):
            if entry.isdigit():
                info = self._read_process(int(entry))
                if info is not None:
                    found.append(info)
        return found

    def detailed_processes(self, pids=None) -> list[ProcessInfo]:
        if pids is None:
            wanted = [int(e) for e in os.listdir(PROC) if e.isdigit()]
        else:
            wanted = sorted({int(p) for p in pids})[:200]
        return [info for info in (self._read_process(pid, True) for pid in wanted) if info is not None]

    def _same(self, process: ProcessInfo) -> bool:
        """Le PID désigne-t-il toujours le même processus ? False s'il n'existe plus ; erreur s'il a changé."""
        current = self._read_process(process.pid)
        if current is None:
            return False
        if (process.created and current.created != process.created) or (process.image and current.image != process.image):
            raise OSError(f"Le PID {process.pid} désigne désormais un autre processus.")
        return True

    def _signal(self, process: ProcessInfo, number: int) -> None:
        if process.pid <= 1 or process.pid == os.getpid():
            raise OSError("Ce processus ne peut pas être touché.")
        if not self._same(process):
            return
        try:
            os.kill(process.pid, number)
        except ProcessLookupError:
            return

    def suspend(self, process: ProcessInfo) -> None:
        self._signal(process, signal.SIGSTOP)

    def resume(self, process: ProcessInfo) -> None:
        self._signal(process, signal.SIGCONT)

    def terminate(self, process: ProcessInfo) -> None:
        self._signal(process, signal.SIGCONT)  # un processus arrêté ne reçoit SIGTERM qu'après SIGCONT
        self._signal(process, signal.SIGTERM)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if self._read_process(process.pid) is None or not self._same_quiet(process):
                return
            time.sleep(0.05)
        self._signal(process, signal.SIGKILL)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if not self._same_quiet(process):
                return
            time.sleep(0.05)
        raise OSError(f"Le processus {process.pid} ne s'est pas arrêté.")

    def _same_quiet(self, process: ProcessInfo) -> bool:
        try:
            return self._same(process)
        except OSError:
            return False

    # --- démarrage automatique ----------------------------------------------------------------------
    @staticmethod
    def _autostart_dirs(include_system: bool) -> list[Path]:
        config = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        dirs = [config / "autostart"]
        if include_system:
            dirs.append(Path("/etc/xdg/autostart"))
        return dirs

    @staticmethod
    def _desktop_exec(path: Path) -> tuple[str, bool]:
        command, enabled = "", True
        try:
            for line in path.read_text(errors="replace").splitlines():
                if line.startswith("Exec="):
                    command = line[5:].strip()
                elif line.strip().lower() in ("hidden=true", "x-gnome-autostart-enabled=false"):
                    enabled = False
        except OSError:
            pass
        return command, enabled

    def persistence(self, include_system: bool = True) -> tuple[list[PersistenceEntry], list[str]]:
        entries: list[PersistenceEntry] = []
        errors: list[str] = []
        for folder in self._autostart_dirs(include_system):
            try:
                for item in sorted(folder.iterdir()):
                    if item.suffix == ".desktop" and item.is_file():
                        _command, enabled = self._desktop_exec(item)
                        entries.append(PersistenceEntry("dossier", str(folder), item.name, str(item), enabled=enabled))
            except FileNotFoundError:
                continue
            except OSError as error:
                errors.append(f"Dossier de démarrage : {error}")
        for scope, wants in (("user", Path.home() / ".config/systemd/user"),) + (
                (("system", Path("/etc/systemd/system")),) if include_system else ()):
            try:
                for target in sorted(wants.glob("*.wants")):
                    for unit in sorted(target.iterdir()):
                        if unit.suffix == ".service":
                            entries.append(PersistenceEntry(
                                "service", "enabled", unit.name, self._exec_start(unit), hive=scope))
            except OSError as error:
                errors.append(f"systemd ({scope}) : {error}")
        return entries, errors

    @staticmethod
    def _exec_start(unit: Path) -> str:
        try:
            text = unit.resolve().read_text(errors="replace")
        except OSError:
            return ""
        for line in text.splitlines():
            if line.startswith("ExecStart="):
                return line[len("ExecStart="):].lstrip("-@+!: ").strip()
        return ""

    @staticmethod
    def _systemctl(scope: str, *args: str) -> str:
        command = ["systemctl"] + (["--user"] if scope == "user" else []) + list(args)
        return _run(command)

    def describe_persistence(self, entry: PersistenceEntry, backup_folder: Path) -> dict:
        record = {"kind": entry.kind, "location": entry.location, "name": entry.name,
                  "command": entry.command, "hive": entry.hive, "view": 0}
        if entry.kind == "dossier":
            backup_folder.mkdir(parents=True, exist_ok=True)
            record["backup"] = str(backup_folder / (Path(entry.command).name + f".{os.urandom(4).hex()}.desactive"))
        elif entry.kind == "service":
            try:
                record["running"] = self._systemctl(entry.hive or "system", "is-active", entry.name).strip() == "active"
            except OSError:
                record["running"] = False
            record["start_mode"] = entry.location
        else:
            raise ValueError(f"Type de démarrage inconnu : {entry.kind}")
        return record

    def apply_disable(self, record: dict) -> None:
        if record["kind"] == "dossier":
            shutil.move(record["command"], record["backup"])
        elif record["kind"] == "service":
            self._systemctl(record.get("hive") or "system", "disable", "--now", record["name"])
        else:
            raise ValueError("Type de démarrage inconnu.")

    def restore_persistence(self, record: dict) -> None:
        kind = record.get("kind")
        if kind == "dossier":
            original, backup = Path(record["command"]), Path(record["backup"])
            if not backup.exists():
                if original.exists():
                    return
                raise FileNotFoundError("La copie désactivée est introuvable.")
            if original.exists():
                raise FileExistsError("Un fichier porte déjà ce nom dans le dossier de démarrage.")
            shutil.move(str(backup), str(original))
        elif kind == "service":
            scope = record.get("hive") or "system"
            self._systemctl(scope, "enable", record["name"])
            if record.get("running"):
                self._systemctl(scope, "start", record["name"])
        else:
            raise ValueError("Sauvegarde de démarrage invalide.")

    # --- fichiers et droits ------------------------------------------------------------------------------
    def is_admin(self) -> bool:
        return os.geteuid() == 0

    def clear_attributes(self, path: Path) -> None:
        if shutil.which("chattr"):
            try:
                _run(["chattr", "-i", "-a", str(path)])
            except OSError:
                pass
        os.chmod(path, (path.stat().st_mode & 0o7777) | 0o600)

    def take_ownership(self, path: Path) -> None:
        if not self.is_admin():
            raise OSError("Les droits administrateur (root) sont nécessaires.")
        os.chown(path, 0, -1)
        os.chmod(path, (path.stat().st_mode & 0o7777) | 0o600)

    def delete_on_reboot(self, path: Path) -> None:
        """Pas d'équivalent direct : on dépose une règle systemd-tmpfiles exécutée au prochain démarrage."""
        folder = Path("/etc/tmpfiles.d")
        if not self.is_admin() or not folder.is_dir():
            raise OSError("Suppression au redémarrage impossible sans root et systemd-tmpfiles.")
        (folder / f"sentinelle-{os.urandom(4).hex()}.conf").write_text(f"r {path}\n")


def default_backend():
    if os.name == "nt":
        from winsys import WindowsBackend
        return WindowsBackend()
    return LinuxBackend()
