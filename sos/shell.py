"""Interpréteur de commandes du terminal de Sentinelle OS (sans Tk, testable).

Il travaille sur le vrai système de fichiers. Choix de prudence : `rm` ne
supprime que des fichiers, `rmdir` que des dossiers vides, et rien n'est
exécuté (on ne lance jamais un programme depuis ce terminal).
"""

from __future__ import annotations

import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import NAME, VERSION, sysinfo
from .kernel import Kernel
from .theme import LOGO

B, E = "«b»", "«/»"  # marqueurs de couleur (bleu) interprétés par le terminal
MAX_CAT = 256 * 1024


def strip_markup(text: str) -> str:
    return text.replace(B, "").replace(E, "")


@dataclass
class Result:
    text: str = ""
    action: tuple[Any, ...] | None = None


def split_line(line: str) -> list[str]:
    """Découpe une ligne en gardant les antislashs Windows ; les "guillemets" regroupent."""
    tokens: list[str] = []
    current: list[str] = []
    quoted = False
    started = False
    for char in line:
        if char == '"':
            quoted = not quoted
            started = True
        elif char.isspace() and not quoted:
            if started or current:
                tokens.append("".join(current))
                current, started = [], False
        else:
            current.append(char)
    if current or started:
        tokens.append("".join(current))
    return tokens


class Shell:
    def __init__(
        self,
        kernel: Kernel,
        home: Path | None = None,
        user: str = "robin",
    ) -> None:
        self.kernel = kernel
        self.home = Path(home) if home else Path.home()
        self.user = user
        self.cwd = self.home
        self.history: list[str] = []
        self.commands = {
            "help": self.c_help, "ls": self.c_ls, "cd": self.c_cd, "pwd": self.c_pwd,
            "cat": self.c_cat, "grep": self.c_grep, "echo": self.c_echo,
            "mkdir": self.c_mkdir, "touch": self.c_touch, "rm": self.c_rm,
            "rmdir": self.c_rmdir, "cp": self.c_cp, "mv": self.c_mv,
            "clear": self.c_clear, "whoami": self.c_whoami, "hostname": self.c_hostname,
            "uname": self.c_uname, "date": self.c_date, "uptime": self.c_uptime,
            "ps": self.c_ps, "kill": self.c_kill, "free": self.c_free, "df": self.c_df,
            "neofetch": self.c_neofetch, "dmesg": self.c_dmesg, "open": self.c_open,
            "apps": self.c_apps, "av": self.c_av, "lock": self.c_lock,
            "exit": self.c_logout, "logout": self.c_logout,
            "poweroff": self.c_poweroff, "reboot": self.c_reboot,
            "history": self.c_history,
        }

    # --- aides -------------------------------------------------------------
    @property
    def prompt(self) -> str:
        try:
            relative = self.cwd.relative_to(self.home)
            shown = "~" if relative == Path(".") else "~/" + relative.as_posix()
        except ValueError:
            shown = str(self.cwd)
        return f"{self.user}@{sysinfo.hostname().lower()[:14]}:{shown}$ "

    def resolve(self, argument: str) -> Path:
        if argument == "~" or argument.startswith(("~/", "~\\")):
            argument = str(self.home) + argument[1:]
        path = Path(argument)
        if path.drive and not path.root:  # « D: » ou « C:dossier » : relatif à un lecteur
            path = Path(path.drive + os.sep + str(path)[len(path.drive):])
        if not path.is_absolute():
            path = self.cwd / path
        return Path(os.path.normpath(path))

    def run(self, line: str) -> Result:
        line = line.strip()
        if not line:
            return Result()
        self.history.append(line)
        tokens = split_line(line)
        if not tokens:
            return Result()
        name, arguments = tokens[0].lower(), tokens[1:]
        handler = self.commands.get(name)
        if handler is None:
            return Result(f"{tokens[0]} : commande introuvable (tape « help »)\n")
        try:
            return handler(arguments)
        except OSError as error:
            return Result(f"{name} : {error.strerror or error}\n")
        except Exception as error:  # une commande défaillante ne doit jamais casser le terminal
            return Result(f"{name} : erreur interne ({type(error).__name__})\n")

    def complete(self, line: str) -> list[str]:
        """Candidats de complétion pour le dernier mot de la ligne."""
        tokens = split_line(line)
        if line and line[-1].isspace():
            tokens.append("")
        if len(tokens) <= 1:
            prefix = tokens[0].lower() if tokens else ""
            return sorted(name for name in self.commands if name.startswith(prefix))
        word = tokens[-1]
        if tokens[0].lower() == "open":
            return sorted(
                item.app_id for item in self.kernel.manifests()
                if item.app_id.startswith(word.lower())
            )
        directory_part, separator, prefix = word.replace("\\", "/").rpartition("/")
        base = self.resolve(directory_part + separator) if separator else self.cwd
        try:
            names = os.listdir(base)
        except OSError:
            return []
        matches = []
        for name in sorted(names):
            if name.lower().startswith(prefix.lower()):
                full = directory_part + separator + name
                matches.append(full + ("/" if (base / name).is_dir() else ""))
        return matches

    # --- fichiers ----------------------------------------------------------
    def c_ls(self, args: list[str]) -> Result:
        flags = {a for a in args if a.startswith("-")}
        targets = [a for a in args if not a.startswith("-")] or ["."]
        long = any("l" in f for f in flags)
        hidden = any("a" in f for f in flags)
        output = []
        for target in targets:
            path = self.resolve(target)
            if not path.exists():
                output.append(f"ls : {target} : introuvable\n")
                continue
            if path.is_file():
                output.append(path.name + "\n")
                continue
            if len(targets) > 1:
                output.append(f"{target} :\n")
            entries = sorted(path.iterdir(), key=lambda p: (not _is_dir(p), p.name.lower()))
            for entry in entries:
                if entry.name.startswith(".") and not hidden:
                    continue
                label = f"{B}{entry.name}/{E}" if _is_dir(entry) else entry.name
                if long:
                    try:
                        info = entry.stat()
                        size = "<dir>" if _is_dir(entry) else sysinfo.format_size(info.st_size)
                        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(info.st_mtime))
                    except OSError:
                        size, when = "?", "?"
                    output.append(f"{size:>10}  {when}  {label}\n")
                else:
                    output.append(label + "\n")
        return Result("".join(output))

    def c_cd(self, args: list[str]) -> Result:
        target = self.resolve(args[0]) if args else self.home
        if not target.is_dir():
            return Result(f"cd : {args[0] if args else target} : dossier introuvable\n")
        self.cwd = target
        return Result()

    def c_pwd(self, args: list[str]) -> Result:
        return Result(f"{self.cwd}\n")

    def _read_text(self, path: Path) -> str | None:
        with open(path, "rb") as handle:
            data = handle.read(MAX_CAT + 1)
        if b"\x00" in data[:4096]:
            return None
        return data[:MAX_CAT].decode("utf-8", "replace") + (
            "\n[… tronqué]" if len(data) > MAX_CAT else ""
        )

    def c_cat(self, args: list[str]) -> Result:
        if not args:
            return Result("cat : fichier manquant\n")
        output = []
        for argument in args:
            path = self.resolve(argument)
            if not path.is_file():
                output.append(f"cat : {argument} : fichier introuvable\n")
                continue
            text = self._read_text(path)
            if text is None:
                output.append(f"cat : {argument} : fichier binaire, non affiché\n")
            else:
                output.append(text if text.endswith("\n") else text + "\n")
        return Result("".join(output))

    def c_grep(self, args: list[str]) -> Result:
        if len(args) < 2:
            return Result("usage : grep MOTIF FICHIER...\n")
        pattern = args[0].lower()
        output = []
        for argument in args[1:]:
            path = self.resolve(argument)
            if not path.is_file():
                output.append(f"grep : {argument} : fichier introuvable\n")
                continue
            text = self._read_text(path)
            if text is None:
                continue
            for number, line in enumerate(text.splitlines(), 1):
                if pattern in line.lower():
                    prefix = f"{argument}:" if len(args) > 2 else ""
                    output.append(f"{prefix}{B}{number}{E}:{line}\n")
        return Result("".join(output))

    def c_echo(self, args: list[str]) -> Result:
        return Result(" ".join(args) + "\n")

    def c_mkdir(self, args: list[str]) -> Result:
        if not args:
            return Result("mkdir : nom manquant\n")
        for argument in args:
            self.resolve(argument).mkdir(parents=True, exist_ok=True)
        return Result()

    def c_touch(self, args: list[str]) -> Result:
        if not args:
            return Result("touch : nom manquant\n")
        for argument in args:
            self.resolve(argument).touch()
        return Result()

    def c_rm(self, args: list[str]) -> Result:
        names = [a for a in args if not a.startswith("-")]
        if not names:
            return Result("rm : fichier manquant\n")
        output = []
        for argument in names:
            path = self.resolve(argument)
            if path.is_dir():
                output.append(
                    f"rm : {argument} : c'est un dossier (rm ne supprime que des fichiers)\n"
                )
            elif not path.exists():
                output.append(f"rm : {argument} : introuvable\n")
            else:
                path.unlink()
        return Result("".join(output))

    def c_rmdir(self, args: list[str]) -> Result:
        if not args:
            return Result("rmdir : nom manquant\n")
        output = []
        for argument in args:
            try:
                self.resolve(argument).rmdir()
            except OSError as error:
                output.append(f"rmdir : {argument} : {error.strerror or error}\n")
        return Result("".join(output))

    def _copy_or_move(self, args: list[str], move: bool) -> Result:
        name = "mv" if move else "cp"
        names = [a for a in args if not a.startswith("-")]
        force = "-f" in args
        if len(names) != 2:
            return Result(f"usage : {name} [-f] SOURCE DESTINATION\n")
        source, destination = self.resolve(names[0]), self.resolve(names[1])
        if not source.exists():
            return Result(f"{name} : {names[0]} : introuvable\n")
        if destination.is_dir():
            destination = destination / source.name
        if destination.exists() and not force:
            return Result(f"{name} : {destination.name} existe déjà (-f pour écraser)\n")
        if source.is_dir():
            if move:
                shutil.move(str(source), str(destination))
            else:
                return Result("cp : les dossiers ne sont pas copiés ici\n")
        elif move:
            shutil.move(str(source), str(destination))
        else:
            shutil.copy2(source, destination)
        return Result()

    def c_cp(self, args: list[str]) -> Result:
        return self._copy_or_move(args, move=False)

    def c_mv(self, args: list[str]) -> Result:
        return self._copy_or_move(args, move=True)

    # --- système -----------------------------------------------------------
    def c_clear(self, args: list[str]) -> Result:
        return Result(action=("clear",))

    def c_whoami(self, args: list[str]) -> Result:
        return Result(self.user + "\n")

    def c_hostname(self, args: list[str]) -> Result:
        return Result(sysinfo.hostname().lower() + "\n")

    def c_uname(self, args: list[str]) -> Result:
        text = f"{NAME} {VERSION}"
        if "-a" in args:
            text += f" {sysinfo.hostname().lower()} {sysinfo.os_name()} (couche logicielle)"
        return Result(text + "\n")

    def c_date(self, args: list[str]) -> Result:
        return Result(sysinfo.timestamp() + "\n")

    def c_uptime(self, args: list[str]) -> Result:
        return Result(f"session : {sysinfo.format_duration(self.kernel.uptime())}\n")

    def c_ps(self, args: list[str]) -> Result:
        lines = [f"{B}  PID  ESPACE  DURÉE      COMMANDE{E}\n"]
        now = self.kernel.uptime() + self.kernel.boot_time
        for item in self.kernel.running():
            age = sysinfo.format_duration(now - item.started)
            lines.append(f"{item.pid:5d}  {item.workspace:^6d}  {age}   {item.name}\n")
        if len(lines) == 1:
            lines.append("(aucune application ouverte)\n")
        return Result("".join(lines))

    def c_kill(self, args: list[str]) -> Result:
        if not args or not (args[0].isascii() and args[0].isdigit()):
            return Result("usage : kill PID (voir « ps »)\n")
        pid = int(args[0])
        if self.kernel.kill(pid):
            return Result(f"processus {pid} terminé\n")
        return Result(
            f"kill : {pid} : inconnu (seules les applis de {NAME} sont gérées ici)\n"
        )

    def c_free(self, args: list[str]) -> Result:
        usage = sysinfo.memory()
        if usage is None:
            return Result("free : mémoire indisponible\n")
        used, total = usage
        return Result(
            f"utilisée : {sysinfo.format_size(used)} / {sysinfo.format_size(total)}\n"
            f"{sysinfo.bar(used / total if total else 0)}\n"
        )

    def c_df(self, args: list[str]) -> Result:
        usage = sysinfo.disk(self.cwd)
        if usage is None:
            return Result("df : disque indisponible\n")
        used, total = usage
        return Result(
            f"{self.cwd.anchor or '/'}  {sysinfo.format_size(used)} / "
            f"{sysinfo.format_size(total)}\n{sysinfo.bar(used / total if total else 0)}\n"
        )

    def c_dmesg(self, args: list[str]) -> Result:
        return Result("\n".join(self.kernel.dmesg(60)) + "\n")

    def info_lines(self) -> list[str]:
        memory = sysinfo.memory()
        ram = (
            f"{sysinfo.format_size(memory[0])} / {sysinfo.format_size(memory[1])}"
            if memory else "n/d"
        )
        names = ", ".join(item.name for item in self.kernel.running()) or "aucune"
        return [
            f"{B}{self.user}{E}@{B}{sysinfo.hostname().lower()}{E}",
            "-" * 22,
            f"{B}OS{E}       {NAME} {VERSION}",
            f"{B}Base{E}     {sysinfo.os_name()}",
            f"{B}Session{E}  {sysinfo.format_duration(self.kernel.uptime())}",
            f"{B}Shell{E}    sosh",
            f"{B}Apps{E}     {names}",
            f"{B}Mémoire{E}  {ram}",
        ]

    def c_neofetch(self, args: list[str]) -> Result:
        info = self.info_lines()
        logo = [f"{B}{line}{E}" for line in LOGO]
        width = len(LOGO[0])
        rows = max(len(logo), len(info))
        lines = []
        for index in range(rows):
            left = logo[index] if index < len(logo) else " " * width
            right = info[index] if index < len(info) else ""
            lines.append(f"{left}   {right}")
        return Result("\n".join(lines) + "\n")

    # --- applications ------------------------------------------------------
    def c_apps(self, args: list[str]) -> Result:
        lines = [f"{B}{item.app_id:<12}{E} {item.description}\n" for item in self.kernel.manifests()]
        return Result("".join(lines))

    def c_open(self, args: list[str]) -> Result:
        if not args:
            return self.c_apps([])
        manifest = self.kernel.resolve(args[0])
        if manifest is None:
            return Result(f"open : {args[0]} : application inconnue (tape « apps »)\n")
        extra = {}
        if len(args) > 1:
            extra["path"] = str(self.resolve(args[1]))
        return Result(action=("open", manifest.app_id, extra))

    def c_av(self, args: list[str]) -> Result:
        if args and args[0] == "scan":
            if len(args) < 2:
                return Result("usage : av scan CHEMIN\n")
            target = self.resolve(args[1])
            if not target.exists():
                return Result(f"av : {args[1]} : introuvable\n")
            return Result(
                f"analyse de {target} confiée à Sentinelle…\n",
                ("open", "sentinelle", {"target": str(target)}),
            )
        return Result(action=("open", "sentinelle", {}))

    def c_lock(self, args: list[str]) -> Result:
        return Result(action=("lock",))

    def c_logout(self, args: list[str]) -> Result:
        return Result(action=("logout",))

    def c_poweroff(self, args: list[str]) -> Result:
        return Result("arrêt de Sentinelle OS…\n", ("poweroff",))

    def c_reboot(self, args: list[str]) -> Result:
        return Result("redémarrage de Sentinelle OS…\n", ("reboot",))

    def c_history(self, args: list[str]) -> Result:
        return Result(
            "".join(f"{number:4d}  {line}\n" for number, line in enumerate(self.history, 1))
        )

    def c_help(self, args: list[str]) -> Result:
        groups = (
            ("fichiers", "ls cd pwd cat grep echo mkdir touch cp mv rm rmdir"),
            ("système", "ps kill free df uptime dmesg uname date whoami hostname neofetch"),
            ("sessions", "open apps av lock exit poweroff reboot clear history"),
        )
        lines = [f"{B}Sentinelle OS — sosh{E}\n"]
        for title, names in groups:
            lines.append(f"  {title:<9} {names}\n")
        lines.append(
            "\n  av scan CHEMIN  : analyse avec Sentinelle     open APP : ouvre une appli\n"
            "  Tab complète · ↑/↓ historique · Ctrl+L efface\n"
            "  Ici, rm ne supprime que des fichiers et rien n'est jamais exécuté.\n"
        )
        return Result("".join(lines))


def _is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False
