"""Terminal : shell interactif réel (bash) dans une fenêtre Tk, via un pseudo-terminal."""

from __future__ import annotations

import os
import pty
import re
import select
import signal
import subprocess
import threading
import tkinter as tk

from ..style import init_app

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[()][A-Z0-9]")


class Terminal:
    def __init__(self, cwd: str = "") -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Terminal")
        self.c = self.theme.colors
        self.root.geometry("860x520")
        self.text = tk.Text(self.root, bg="#0c0c0c", fg="#cccccc", insertbackground="#ffffff", relief="flat", font=self.theme.fonts["mono"],
                            wrap="char", padx=8, pady=6, undo=False)
        self.text.pack(fill="both", expand=True)
        self.text.focus_set()
        self.text.bind("<Key>", self._key)
        self.text.bind("<<Paste>>", self._paste)
        self.text.bind("<Button-2>", self._paste)
        self.text.bind("<Control-Shift-C>", lambda _e: self.text.event_generate("<<Copy>>"))
        self.text.bind("<Control-Shift-V>", self._paste)
        master, slave = pty.openpty()
        env = dict(os.environ, TERM="dumb", PS1="\\u@sentinelle:\\w\\$ ", COLUMNS="110", LINES="30")
        shell = os.environ.get("SHELL") or "/bin/bash"
        self.proc = subprocess.Popen([shell, "-i"], stdin=slave, stdout=slave, stderr=slave, env=env,
                                     cwd=cwd if cwd and os.path.isdir(cwd) else os.path.expanduser("~"), start_new_session=True, close_fds=True)
        os.close(slave)
        self.fd = master
        threading.Thread(target=self._reader, daemon=True).start()
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self._poll()

    def _reader(self) -> None:
        self.buffer: list[str] = []
        self.lock = threading.Lock()
        while True:
            try:
                ready, _, _ = select.select([self.fd], [], [], 0.2)
                if ready:
                    data = os.read(self.fd, 4096)
                    if not data:
                        break
                    with self.lock:
                        self.buffer.append(data.decode("utf-8", "replace"))
            except OSError:
                break
        with self.lock:
            self.buffer.append("\n[processus terminé]\n")

    def _poll(self) -> None:
        lock = getattr(self, "lock", None)
        if lock:
            with lock:
                chunks, self.buffer = self.buffer, []
            for chunk in chunks:
                self._write(chunk)
        self.root.after(40, self._poll)

    def _write(self, data: str) -> None:
        data = ANSI.sub("", data)
        for part in re.split(r"(\r|\x08|\x07)", data):
            if part == "\r":
                self.text.mark_set("insert", "end-1c linestart")
            elif part == "\x08":
                self.text.mark_set("insert", "insert-1c")
            elif part == "\x07" or not part:
                continue
            else:
                end = self.text.index("insert lineend")
                for piece in part.split("\n"):
                    pass
                lines = part.split("\n")
                for i, piece in enumerate(lines):
                    if i:
                        self.text.mark_set("insert", "end-1c")
                        self.text.insert("insert", "\n")
                    if piece:
                        stop = self.text.index(f"insert+{len(piece)}c")
                        if self.text.compare(stop, "<=", "insert lineend"):
                            self.text.delete("insert", stop)
                        self.text.insert("insert", piece)
        self.text.mark_set("insert", "end-1c")
        self.text.see("end")

    def _send(self, data: str) -> None:
        try:
            os.write(self.fd, data.encode("utf-8"))
        except OSError:
            pass

    def _key(self, event: tk.Event) -> str:
        keymap = {"Return": "\r", "BackSpace": "\x7f", "Tab": "\t", "Up": "\x1b[A", "Down": "\x1b[B", "Right": "\x1b[C", "Left": "\x1b[D",
                  "Home": "\x1b[H", "End": "\x1b[F", "Delete": "\x1b[3~", "Escape": "\x1b"}
        if event.state & 0x4 and event.keysym.lower() == "c" and not event.state & 0x1:
            self._send("\x03")
            return "break"
        if event.state & 0x4 and len(event.keysym) == 1 and event.keysym.isalpha() and not event.state & 0x1:
            self._send(chr(ord(event.keysym.lower()) - 96))
            return "break"
        if event.keysym in keymap:
            self._send(keymap[event.keysym])
        elif event.char:
            self._send(event.char)
        return "break"

    def _paste(self, _e=None) -> str:
        try:
            self._send(self.root.clipboard_get())
        except tk.TclError:
            pass
        return "break"

    def close(self) -> None:
        try:
            os.killpg(self.proc.pid, signal.SIGHUP)
        except (OSError, ProcessLookupError):
            pass
        self.root.destroy()


def run(arg: str = "") -> None:
    Terminal(arg).root.mainloop()
