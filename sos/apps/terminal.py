"""Terminal « sosh » : fenêtre de texte branchée sur sos.shell.Shell."""

from __future__ import annotations

import getpass
import os
import tkinter as tk

from ..context import AppContext
from ..shell import B, E, Shell
from ..theme import ACCENT, BG, MONO, TEXT

MAX_LINES = 3000


def default_user() -> str:
    try:
        return (getpass.getuser() or "robin").lower()[:16]
    except Exception:
        return "robin"


class TerminalApp(tk.Frame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, bg=BG)
        self.ctx = ctx
        self.shell = Shell(ctx.kernel, user=ctx.config.username or default_user())
        if ctx.extra.get("path"):
            from pathlib import Path

            target = Path(ctx.extra["path"])
            if target.is_dir():
                self.shell.cwd = target
        self.text = tk.Text(
            self, bg=BG, fg=TEXT, insertbackground=ACCENT, font=(MONO, 10),
            relief="flat", highlightthickness=0, wrap="word", padx=8, pady=6,
            selectbackground="#12507f", insertwidth=2,
        )
        self.text.pack(fill="both", expand=True)
        self.text.tag_configure("prompt", foreground=ACCENT, font=(MONO, 10, "bold"))
        self.text.tag_configure("b", foreground=ACCENT, font=(MONO, 10, "bold"))
        self._browse = -1
        self._draft = ""
        self.text.bind("<Return>", self._enter)
        self.text.bind("<BackSpace>", self._backspace)
        self.text.bind("<Left>", self._left)
        self.text.bind("<Home>", self._home)
        self.text.bind("<Up>", lambda _e: self._history(-1))
        self.text.bind("<Down>", lambda _e: self._history(1))
        self.text.bind("<Tab>", self._tab)
        self.text.bind("<Control-l>", self._clear_key)
        self.text.bind("<Control-c>", self._interrupt)
        self.text.bind("<Key>", self._key)
        self.text.bind("<Delete>", self._guard_edit)
        self.text.bind("<<Cut>>", self._guard_edit)
        self.text.bind("<<Paste>>", self._key)
        self.text.bind("<Button-1>", lambda _e: self.text.focus_set())
        self._write("Sentinelle OS — terminal sosh. Tape « help ».\n\n")
        self._write_markup(self.shell.run("neofetch").text)
        self.shell.history.clear()
        self._prompt()

    # --- API fenêtre ---------------------------------------------------------
    def focus_main(self) -> None:
        self.text.focus_set()

    # --- affichage -----------------------------------------------------------
    def _write(self, value: str, tag: str = "") -> None:
        self.text.insert("end", value, tag)
        self.text.see("end")

    def _write_markup(self, value: str) -> None:
        blue = False
        position = 0
        while position < len(value):
            starts = [(value.find(marker, position), marker) for marker in (B, E)]
            starts = [item for item in starts if item[0] != -1]
            if not starts:
                self._write(value[position:], "b" if blue else "")
                break
            index, marker = min(starts)
            self._write(value[position:index], "b" if blue else "")
            blue = marker == B
            position = index + len(marker)
        lines = int(self.text.index("end-1c").split(".")[0])
        if lines > MAX_LINES:
            self.text.delete("1.0", f"{lines - MAX_LINES + 500}.0")

    def _prompt(self) -> None:
        self._write(self.shell.prompt, "prompt")
        self.text.mark_set("input", "end-1c")
        self.text.mark_gravity("input", "left")
        self._browse = -1

    def _line(self) -> str:
        return self.text.get("input", "end-1c")

    def _replace_line(self, value: str) -> None:
        self.text.delete("input", "end-1c")
        self.text.insert("end-1c", value)
        self.text.mark_set("insert", "end-1c")

    # --- clavier ---------------------------------------------------------------
    def _protect_selection(self) -> bool:
        """Une sélection qui touche l'historique ne doit pas être effacée par la frappe."""
        ranges = self.text.tag_ranges("sel")
        if ranges and self.text.compare(ranges[0], "<", "input"):
            self.text.tag_remove("sel", "1.0", "end")
            return True
        return False

    def _key(self, _event: tk.Event) -> None:
        self._protect_selection()
        if self.text.compare("insert", "<", "input"):
            self.text.mark_set("insert", "end-1c")

    def _guard_edit(self, _event: tk.Event) -> str | None:
        if self._protect_selection() or self.text.compare("insert", "<", "input"):
            return "break"
        return None

    def _backspace(self, _event: tk.Event) -> str | None:
        if self.text.tag_ranges("sel"):
            return "break"
        if self.text.compare("insert", "<=", "input"):
            return "break"
        return None

    def _left(self, _event: tk.Event) -> str | None:
        return "break" if self.text.compare("insert", "<=", "input") else None

    def _home(self, _event: tk.Event) -> str:
        self.text.mark_set("insert", "input")
        return "break"

    def _enter(self, _event: tk.Event) -> str:
        line = self._line()
        self.text.mark_set("insert", "end-1c")
        self._write("\n")
        result = self.shell.run(line)
        if not self.winfo_exists():  # la commande a fermé ce terminal (kill de soi-même)
            return "break"
        if result.action == ("clear",):
            self.text.delete("1.0", "end")
        elif result.text:
            self._write_markup(result.text)
        self._prompt()
        if result.action and result.action != ("clear",):
            self._dispatch(result.action)
        return "break"

    def _dispatch(self, action: tuple) -> None:
        desktop = self.ctx.desktop
        if action[0] == "open":
            desktop.launch(action[1], **action[2])
        else:
            desktop.request(action[0])

    def _history(self, step: int) -> str:
        history = self.shell.history
        if not history:
            return "break"
        if self._browse == -1:
            if step > 0:
                return "break"
            self._draft = self._line()
            self._browse = len(history)
        self._browse = min(len(history), max(0, self._browse + step))
        self._replace_line(self._draft if self._browse == len(history) else history[self._browse])
        if self._browse == len(history):
            self._browse = -1
        return "break"

    def _tab(self, _event: tk.Event) -> str:
        line = self._line()
        matches = self.shell.complete(line)
        if not matches:
            return "break"
        stub = line if line[-1:].isspace() or not line else line.rsplit(" ", 1)[-1]
        head = line[: len(line) - len(stub)] if stub else line
        if len(matches) == 1:
            suffix = " " if not matches[0].endswith("/") else ""
            choice = f'"{matches[0]}"' if " " in matches[0] else matches[0]
            self._replace_line(head + choice + suffix)
            return "break"
        common = os.path.commonprefix(matches)
        if len(common) > len(stub):
            self._replace_line(head + common)
        else:
            self._write("\n" + "  ".join(matches) + "\n")
            self._prompt()
            self._replace_line(line)
        return "break"

    def _clear_key(self, _event: tk.Event) -> str:
        line = self._line()
        self.text.delete("1.0", "end")
        self._prompt()
        self._replace_line(line)
        return "break"

    def _interrupt(self, _event: tk.Event) -> str | None:
        if self.text.tag_ranges("sel"):
            return None
        self.text.mark_set("insert", "end-1c")
        self._write("^C\n")
        self._prompt()
        return "break"
