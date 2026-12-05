"""Accès Windows utilisés pour neutraliser une menace (processus, démarrage, fichiers)."""

from __future__ import annotations

import base64
import ctypes
import json
import os
import shutil
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    parent: int
    name: str
    image: str
    command: str = ""
    created: int = 0


@dataclass(frozen=True)
class PersistenceEntry:
    kind: str  # "registre", "dossier", "tache" ou "service"
    location: str
    name: str
    command: str
    hive: str = ""
    view: int = 0
    enabled: bool = True


_TERMINATE = 0x0001
_SUSPEND_RESUME = 0x0800
_QUERY_LIMITED = 0x1000
_SYNCHRONIZE = 0x00100000
_SNAPPROCESS = 0x2
_MOVE_DELAY_UNTIL_REBOOT = 0x4
_FILE_ATTRIBUTE_NORMAL = 0x80
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion"


def _require_windows() -> None:
    if os.name != "nt":
        raise OSError("Cette action nécessite Windows.")


def _execute(command: list[str], timeout: int, **options) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            command, capture_output=True, errors="replace", timeout=timeout, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), **options,
        )
    except subprocess.TimeoutExpired as error:
        raise OSError(f"{command[0]} n'a pas répondu en {timeout} s.") from error


def run_command(command: list[str], timeout: int = 120) -> str:
    result = _execute(command, timeout, text=True)
    if result.returncode:
        message = (result.stderr or result.stdout).strip()
        raise OSError(message[-600:] or f"{command[0]} a échoué.")
    return result.stdout


def powershell(script: str, *arguments: str) -> str:
    """Exécute un script fixe ; les valeurs passent par l'environnement, jamais dans le code."""
    _require_windows()
    executable = shutil.which("powershell.exe")
    if executable is None:
        raise FileNotFoundError("PowerShell n'a pas été trouvé.")
    environment = dict(os.environ)
    for index, value in enumerate(arguments):
        environment[f"SENTINELLE_ARG{index}"] = value
    result = _execute(
        [executable, "-NoProfile", "-NonInteractive", "-Command",
         "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n" + script],
        180, encoding="utf-8", env=environment,
    )
    if result.returncode:
        raise OSError(result.stderr.strip()[-600:] or "PowerShell a échoué.")
    return result.stdout


def _json_list(output: str) -> list[dict]:
    try:
        value = json.loads(output.strip() or "[]")
    except json.JSONDecodeError as error:
        raise OSError("PowerShell a retourné une réponse invalide.") from error
    if isinstance(value, dict):
        value = [value]
    return [item for item in value if isinstance(item, dict)]


_KNOWN_FOLDERS = {
    "Desktop": "B4BFCC3A-DB2C-424C-B029-7FE99A87C641",
    "Documents": "FDD39AD0-238F-46AF-ADB4-6C85480369C7",
    "Downloads": "374DE290-123F-4565-9164-39C4925E467B",
    "Pictures": "33E28130-4E1E-4676-835A-98395C3BC3BB",
}


def known_folder(name: str) -> Path:
    """Vrai emplacement d'un dossier personnel (même déplacé vers OneDrive)."""
    fallback = Path.home() / name
    if os.name != "nt":
        return fallback
    import uuid

    identifier = (ctypes.c_ubyte * 16)(*uuid.UUID(_KNOWN_FOLDERS[name]).bytes_le)
    result = ctypes.c_void_p()
    function = ctypes.windll.shell32.SHGetKnownFolderPath
    function.argtypes = (ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p,
                         ctypes.POINTER(ctypes.c_void_p))
    function.restype = ctypes.c_long
    release = ctypes.windll.ole32.CoTaskMemFree
    release.argtypes = (ctypes.c_void_p,)
    try:
        if function(identifier, 0, None, ctypes.byref(result)) != 0:
            return fallback
        return Path(ctypes.wstring_at(result.value))
    finally:
        release(result)


class WindowsBackend:
    """Toutes les actions système ; remplaçable par un faux dans les tests."""

    command_lines_error = ""

    # --- processus -------------------------------------------------------
    def _kernel32(self):
        _require_windows()
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel32.QueryFullProcessImageNameW.argtypes = (
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        )
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.GetProcessTimes.argtypes = (wintypes.HANDLE,) + (
            ctypes.POINTER(wintypes.FILETIME),
        ) * 4
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        kernel32.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
        kernel32.TerminateProcess.restype = wintypes.BOOL
        kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        return kernel32

    def _identity(self, kernel32, handle) -> tuple[str, int]:
        from ctypes import wintypes

        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        image = ""
        if kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            image = buffer.value
        times = [wintypes.FILETIME() for _ in range(4)]
        created = 0
        if kernel32.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
            created = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        return image, created

    def processes(self) -> list[ProcessInfo]:
        """Liste rapide des processus (sans les lignes de commande)."""
        kernel32 = self._kernel32()
        from ctypes import wintypes

        class Entry(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        kernel32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        for function in (kernel32.Process32FirstW, kernel32.Process32NextW):
            function.argtypes = (wintypes.HANDLE, ctypes.POINTER(Entry))
            function.restype = wintypes.BOOL
        snapshot = kernel32.CreateToolhelp32Snapshot(_SNAPPROCESS, 0)
        if snapshot == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        found: list[ProcessInfo] = []
        try:
            entry = Entry()
            entry.dwSize = ctypes.sizeof(Entry)
            more = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
            while more:
                pid = entry.th32ProcessID
                image, created = "", 0
                handle = kernel32.OpenProcess(_QUERY_LIMITED, False, pid)
                if handle:
                    try:
                        image, created = self._identity(kernel32, handle)
                    finally:
                        kernel32.CloseHandle(handle)
                found.append(ProcessInfo(
                    pid, entry.th32ParentProcessID, entry.szExeFile, image,
                    created=created,
                ))
                more = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snapshot)
        return found

    def detailed_processes(self, pids=None) -> list[ProcessInfo]:
        """Ajoute les lignes de commande (plus lent : passe par PowerShell).

        Avec « pids », seules ces lignes de commande sont lues (beaucoup plus rapide)."""
        base = self.processes()
        condition = ""
        if pids is not None:
            wanted = sorted({int(pid) for pid in pids})[:200]
            if not wanted:
                return base
            condition = " -Filter '" + " OR ".join(f"ProcessId={pid}" for pid in wanted) + "'"
        try:
            rows = _json_list(powershell(
                f"ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Process{condition} | "
                "Select-Object ProcessId, CommandLine)"
            ))
        except (OSError, subprocess.SubprocessError) as error:
            self.command_lines_error = str(error)[:200]
            return base
        self.command_lines_error = ""
        commands = {row.get("ProcessId"): row.get("CommandLine") or "" for row in rows}
        return [replace(item, command=commands.get(item.pid, "")) for item in base]

    def _act(self, process: ProcessInfo, access: int, action) -> None:
        """Agit sur un processus après avoir vérifié que le PID désigne toujours le même."""
        kernel32 = self._kernel32()
        handle = kernel32.OpenProcess(access | _QUERY_LIMITED, False, process.pid)
        if not handle:
            error = ctypes.get_last_error()
            if error == 87:  # le processus n'existe plus
                return
            raise ctypes.WinError(error)
        try:
            image, created = self._identity(kernel32, handle)
            if (process.created and created != process.created) or (
                process.image and image.casefold() != process.image.casefold()
            ):
                raise OSError(f"Le PID {process.pid} désigne désormais un autre processus.")
            action(kernel32, handle)
        finally:
            kernel32.CloseHandle(handle)

    def _nt(self, name: str, handle) -> None:
        from ctypes import wintypes

        function = getattr(ctypes.WinDLL("ntdll.dll"), name)
        function.argtypes = (wintypes.HANDLE,)
        function.restype = ctypes.c_long
        status = function(handle)
        if status < 0:
            raise OSError(f"{name} a échoué (0x{status & 0xFFFFFFFF:08X}).")

    def suspend(self, process: ProcessInfo) -> None:
        self._act(process, _SUSPEND_RESUME,
                  lambda _k, handle: self._nt("NtSuspendProcess", handle))

    def resume(self, process: ProcessInfo) -> None:
        self._act(process, _SUSPEND_RESUME,
                  lambda _k, handle: self._nt("NtResumeProcess", handle))

    def terminate(self, process: ProcessInfo) -> None:
        def action(kernel32, handle) -> None:
            if not kernel32.TerminateProcess(handle, 1):
                error = ctypes.get_last_error()
                if kernel32.WaitForSingleObject(handle, 0) != 0:
                    raise ctypes.WinError(error)
            if kernel32.WaitForSingleObject(handle, 5000) != 0:
                raise OSError(f"Le processus {process.pid} ne s'est pas arrêté.")

        self._act(process, _TERMINATE | _SYNCHRONIZE, action)

    # --- démarrage automatique -------------------------------------------
    def persistence(self, include_system: bool = True) -> tuple[list[PersistenceEntry], list[str]]:
        _require_windows()
        import winreg

        entries: list[PersistenceEntry] = []
        errors: list[str] = []
        hives = (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE))
        views = (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY)
        seen: set[tuple] = set()
        for hive_name, hive in hives:
            for view in views:
                for key_name in ("Run", "RunOnce"):
                    location = RUN_KEY + "\\" + key_name
                    try:
                        with winreg.OpenKey(hive, location, 0, winreg.KEY_READ | view) as key:
                            for index in range(winreg.QueryInfoKey(key)[1]):
                                name, command, _kind = winreg.EnumValue(key, index)
                                # HKLM a deux vues distinctes (32 et 64 bits), pas HKCU.
                                identity = (hive_name, view if hive_name == "HKLM" else 0,
                                            location, name, str(command))
                                if identity in seen:
                                    continue
                                seen.add(identity)
                                entries.append(PersistenceEntry(
                                    "registre", location, name, str(command),
                                    hive_name, view,
                                ))
                    except FileNotFoundError:
                        continue
                    except OSError as error:
                        errors.append(f"{hive_name} {key_name} : {error}")
        for variable in ("APPDATA", "ProgramData"):
            root = os.environ.get(variable)
            if not root:
                continue
            folder = Path(root) / "Microsoft/Windows/Start Menu/Programs/Startup"
            try:
                for item in folder.iterdir():
                    if item.name.casefold() == "desktop.ini" or not item.is_file():
                        continue
                    entries.append(PersistenceEntry(
                        "dossier", str(folder), item.name, str(item)
                    ))
            except FileNotFoundError:
                continue
            except OSError as error:
                errors.append(f"Dossier de démarrage : {error}")
        if include_system:
            for label, reader in (("Tâches planifiées", self._tasks), ("Services", self._services)):
                try:
                    entries.extend(reader())
                except (OSError, subprocess.SubprocessError) as error:
                    errors.append(f"{label} : {error}")
        return entries, errors

    def _tasks(self) -> list[PersistenceEntry]:
        rows = _json_list(powershell(
            "$ErrorActionPreference='Stop'\n"
            "$all = @(Get-ScheduledTask)\n"
            "ConvertTo-Json -Compress -InputObject @($all | ForEach-Object {"
            " $t=$_; $t.Actions | Where-Object { $_.Execute } | ForEach-Object {"
            " [pscustomobject]@{Path=$t.TaskPath;Name=$t.TaskName;"
            "Command=\"$($_.Execute) $($_.Arguments)\";On=($t.State -ne 'Disabled')} } })"
        ))
        return [PersistenceEntry(
            "tache", str(row.get("Path", "")), str(row.get("Name", "")),
            str(row.get("Command", "")), enabled=bool(row.get("On", True)),
        ) for row in rows]

    def _services(self) -> list[PersistenceEntry]:
        rows = _json_list(powershell(
            "$ErrorActionPreference='Stop'\n"
            "ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Service | "
            "Select-Object Name, PathName, StartMode)"
        ))
        return [PersistenceEntry(
            "service", str(row.get("StartMode", "")), str(row.get("Name", "")),
            str(row.get("PathName") or ""), enabled=row.get("StartMode") != "Disabled",
        ) for row in rows]

    def describe_persistence(self, entry: PersistenceEntry, backup_folder: Path) -> dict:
        """Lit l'état actuel, sans rien modifier, pour pouvoir le rétablir."""
        _require_windows()
        record = {
            "kind": entry.kind, "location": entry.location, "name": entry.name,
            "command": entry.command, "hive": entry.hive, "view": entry.view,
        }
        if entry.kind == "registre":
            import winreg

            with winreg.OpenKey(
                self._hive(entry.hive), entry.location, 0, winreg.KEY_READ | entry.view
            ) as key:
                value, kind = winreg.QueryValueEx(key, entry.name)
            if str(value) != entry.command:
                raise OSError("La valeur du registre a changé.")
            record["type"] = kind
            if isinstance(value, bytes):
                record["value_b64"] = base64.b64encode(value).decode("ascii")
            else:
                record["value"] = value
        elif entry.kind == "dossier":
            backup_folder.mkdir(parents=True, exist_ok=True)
            record["backup"] = str(backup_folder / (
                Path(entry.command).name + f".{os.urandom(4).hex()}.desactive"
            ))
        elif entry.kind == "service":
            record["start_mode"] = entry.location
            state = powershell(
                "$s = Get-Service -Name $env:SENTINELLE_ARG0 -ErrorAction Stop\n"
                "$k = Get-ItemProperty -LiteralPath (\"HKLM:\\SYSTEM\\CurrentControlSet"
                "\\Services\\\" + $s.Name) -ErrorAction SilentlyContinue\n"
                "\"$($s.Status)|$($k.DelayedAutostart)\"",
                entry.name,
            ).strip().split("|")
            record["running"] = state[0] == "Running"
            record["delayed"] = state[-1] == "1"
        elif entry.kind != "tache":
            raise ValueError(f"Type de démarrage inconnu : {entry.kind}")
        return record

    def _hive(self, name: str):
        import winreg

        return winreg.HKEY_CURRENT_USER if name == "HKCU" else winreg.HKEY_LOCAL_MACHINE

    def apply_disable(self, record: dict) -> None:
        """Désactive l'entrée décrite (sa sauvegarde est déjà écrite)."""
        _require_windows()
        kind, name = record["kind"], record["name"]
        if kind == "registre":
            import winreg

            access = winreg.KEY_SET_VALUE | record["view"]
            with winreg.OpenKey(self._hive(record["hive"]), record["location"], 0, access) as key:
                winreg.DeleteValue(key, name)
        elif kind == "dossier":
            shutil.move(record["command"], record["backup"])
        elif kind == "tache":
            powershell(
                "Disable-ScheduledTask -TaskPath $env:SENTINELLE_ARG0 "
                "-TaskName $env:SENTINELLE_ARG1 -ErrorAction Stop | Out-Null",
                record["location"], name,
            )
        else:
            run_command(["sc.exe", "config", name, "start=", "disabled"])
            try:
                run_command(["sc.exe", "stop", name])
            except OSError:
                pass  # déjà arrêté

    def restore_persistence(self, record: dict) -> None:
        _require_windows()
        kind = record.get("kind")
        if kind == "registre":
            import winreg

            value = (base64.b64decode(record["value_b64"]) if "value_b64" in record
                     else record["value"])
            with winreg.CreateKeyEx(
                self._hive(record["hive"]), record["location"], 0,
                winreg.KEY_SET_VALUE | record["view"],
            ) as key:
                winreg.SetValueEx(key, record["name"], 0, record["type"], value)
        elif kind == "dossier":
            original, backup = Path(record["command"]), Path(record["backup"])
            if not backup.exists():
                if original.exists():
                    return  # la désactivation n'avait pas eu lieu
                raise FileNotFoundError("La copie désactivée est introuvable.")
            if original.exists():
                raise FileExistsError("Un fichier porte déjà ce nom dans le dossier de démarrage.")
            shutil.move(str(backup), str(original))
        elif kind == "tache":
            powershell(
                "Enable-ScheduledTask -TaskPath $env:SENTINELLE_ARG0 "
                "-TaskName $env:SENTINELLE_ARG1 -ErrorAction Stop | Out-Null",
                record["location"], record["name"],
            )
        elif kind == "service":
            mode = {"Auto": "auto", "Manual": "demand", "Boot": "boot",
                    "System": "system"}.get(record.get("start_mode", ""), "demand")
            if mode == "auto" and record.get("delayed"):
                mode = "delayed-auto"
            run_command(["sc.exe", "config", record["name"], "start=", mode])
            if record.get("running"):
                run_command(["sc.exe", "start", record["name"]])
        else:
            raise ValueError("Sauvegarde de démarrage invalide.")

    # --- fichiers et droits ------------------------------------------------
    def is_admin(self) -> bool:
        if os.name != "nt":
            return False
        return bool(ctypes.windll.shell32.IsUserAnAdmin())

    def clear_attributes(self, path: Path) -> None:
        _require_windows()
        if not ctypes.windll.kernel32.SetFileAttributesW(str(path), _FILE_ATTRIBUTE_NORMAL):
            raise ctypes.WinError()

    def take_ownership(self, path: Path) -> None:
        """Rend le fichier modifiable par les administrateurs (droits requis)."""
        _require_windows()
        run_command(["takeown.exe", "/F", str(path), "/A"])
        # S-1-5-32-544 = groupe Administrateurs, quelle que soit la langue de Windows.
        run_command(["icacls.exe", str(path), "/grant", "*S-1-5-32-544:F"])

    def delete_on_reboot(self, path: Path) -> None:
        _require_windows()
        move = ctypes.WinDLL("kernel32.dll", use_last_error=True).MoveFileExW
        move.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong)
        if not move(str(path), None, _MOVE_DELAY_UNTIL_REBOOT):
            raise ctypes.WinError(ctypes.get_last_error())


def relaunch_as_admin() -> None:
    """Redémarre Sentinelle avec les droits administrateur (invite Windows)."""
    _require_windows()
    import sys

    if getattr(sys, "frozen", False):
        parameters = subprocess.list2cmdline(sys.argv[1:])
    else:
        parameters = subprocess.list2cmdline([str(Path(__file__).with_name("app.py"))])
    result = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, parameters, None, 1
    )
    if result <= 32:
        raise OSError("La demande d'élévation a été refusée ou a échoué.")
