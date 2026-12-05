"""Informations système sans dépendance externe (Windows et Linux)."""

from __future__ import annotations

import csv
import io
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"


def format_size(value: float) -> str:
    size = float(value)
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if size < 1024 or unit == "To":
            return f"{size:.0f} {unit}" if unit == "o" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} To"


def format_duration(seconds: float) -> str:
    total = int(max(0, seconds))
    days, rest = divmod(total, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{days} j {hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def bar(fraction: float, width: int = 20) -> str:
    fraction = min(1.0, max(0.0, fraction))
    filled = round(fraction * width)
    return "[" + "█" * filled + "·" * (width - filled) + f"] {fraction * 100:3.0f}%"


class CpuMeter:
    """Pourcentage CPU depuis le dernier appel à `sample()`."""

    def __init__(self) -> None:
        self._last: tuple[int, int] | None = None

    @staticmethod
    def _read() -> tuple[int, int] | None:
        if IS_WINDOWS:
            import ctypes
            from ctypes import wintypes

            idle, kernel, user = (wintypes.FILETIME() for _ in range(3))
            try:
                ok = ctypes.windll.kernel32.GetSystemTimes(
                    ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
                )
            except (AttributeError, OSError):
                return None
            if not ok:
                return None

            def value(item: wintypes.FILETIME) -> int:
                return (item.dwHighDateTime << 32) | item.dwLowDateTime

            # Le temps « kernel » inclut déjà le temps d'inactivité.
            total = value(kernel) + value(user)
            return value(idle), total
        try:
            first = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
            numbers = [int(item) for item in first]
        except (OSError, ValueError, IndexError):
            return None
        idle = numbers[3] + (numbers[4] if len(numbers) > 4 else 0)
        return idle, sum(numbers[:8])

    def sample(self) -> float | None:
        current = self._read()
        if current is None:
            return None
        previous, self._last = self._last, current
        if previous is None:
            return None
        total = current[1] - previous[1]
        if total <= 0:
            return None
        busy = total - (current[0] - previous[0])
        return min(1.0, max(0.0, busy / total))


def memory() -> tuple[int, int] | None:
    """(utilisée, totale) en octets."""
    if IS_WINDOWS:
        import ctypes

        class Status(ctypes.Structure):
            _fields_ = [
                ("length", ctypes.c_ulong), ("load", ctypes.c_ulong),
                ("total", ctypes.c_ulonglong), ("avail", ctypes.c_ulonglong),
                ("pagetotal", ctypes.c_ulonglong), ("pageavail", ctypes.c_ulonglong),
                ("virtualtotal", ctypes.c_ulonglong), ("virtualavail", ctypes.c_ulonglong),
                ("extended", ctypes.c_ulonglong),
            ]

        status = Status()
        status.length = ctypes.sizeof(Status)
        try:
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return None
        except (AttributeError, OSError):
            return None
        return int(status.total - status.avail), int(status.total)
    try:
        values: dict[str, int] = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            values[key] = int(rest.split()[0]) * 1024
        total = values["MemTotal"]
        return total - values.get("MemAvailable", values.get("MemFree", 0)), total
    except (OSError, ValueError, KeyError, IndexError):
        return None


def uptime_seconds() -> float | None:
    if IS_WINDOWS:
        import ctypes

        try:
            tick = ctypes.windll.kernel32.GetTickCount64
            tick.restype = ctypes.c_ulonglong
            return tick() / 1000
        except (AttributeError, OSError):
            return None
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return None


@dataclass(frozen=True)
class SystemProcess:
    pid: int
    name: str
    memory: int


def parse_tasklist(output: str) -> list[SystemProcess]:
    result: list[SystemProcess] = []
    for row in csv.reader(io.StringIO(output)):
        if len(row) < 5:
            continue
        digits_pid = re.sub(r"\D", "", row[1])
        digits_mem = re.sub(r"\D", "", row[4])
        if not digits_pid:
            continue
        result.append(
            SystemProcess(int(digits_pid), row[0], int(digits_mem or 0) * 1024)
        )
    return result


def system_processes() -> list[SystemProcess]:
    if IS_WINDOWS:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            completed = subprocess.run(
                ["tasklist", "/fo", "csv", "/nh"], capture_output=True, timeout=15,
                creationflags=flags, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return []
        text = completed.stdout.decode("oem" if IS_WINDOWS else "utf-8", "replace")
        return parse_tasklist(text)
    page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
    result = []
    try:
        entries = [item for item in os.listdir("/proc") if item.isdigit()]
    except OSError:
        return []
    for entry in entries:
        try:
            stat = Path(f"/proc/{entry}/stat").read_text()
            name = stat[stat.index("(") + 1 : stat.rindex(")")]
            resident = int(Path(f"/proc/{entry}/statm").read_text().split()[1])
        except (OSError, ValueError, IndexError):
            continue
        result.append(SystemProcess(int(entry), name, resident * page))
    return result


def disk(path: str | os.PathLike[str] | None = None) -> tuple[int, int] | None:
    """(utilisé, total) du disque contenant `path`."""
    target = path or (Path.home().anchor or "/")
    try:
        usage = shutil.disk_usage(target)
    except OSError:
        return None
    return usage.used, usage.total


def os_name() -> str:
    if IS_WINDOWS:
        return f"Windows {platform.release()}"
    return platform.system() or "inconnu"


def hostname() -> str:
    return platform.node() or "sentinelle"


def timestamp() -> str:
    return time.strftime("%a %d %b %Y %H:%M:%S")
