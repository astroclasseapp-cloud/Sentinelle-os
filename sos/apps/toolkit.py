"""Base commune des outils de sécurité : formulaire en haut, résultats en bas, travail en fil."""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import filedialog
from typing import Any, Callable

from ..context import AppContext
from ..theme import ACCENT, ALT, BG, HOVER, MONO, MUTED, TEXT

TAGS = {"h": (ACCENT, True), "ok": ("#5ec26a", False), "warn": ("#ffd166", False),
        "bad": ("#ff6b6b", True), "dim": (MUTED, False)}


class ToolFrame(tk.Frame):
    def __init__(self, parent: tk.Misc, ctx: AppContext, title: str, intro: str = "") -> None:
        super().__init__(parent, bg=BG)
        self.ctx = ctx
        self.title_text = title
        self._results: queue.Queue = queue.Queue()
        self.cancel_event = threading.Event()
        self.busy = False
        self.closed = False
        self.progress_text = ""
        self.form = tk.Frame(self, bg=BG)
        self.form.pack(fill="x", padx=10, pady=(8, 2))
        self.buttons = tk.Frame(self, bg=BG)
        self.buttons.pack(fill="x", padx=10, pady=4)
        self.status = tk.StringVar(value=intro)
        tk.Label(self, textvariable=self.status, bg=ALT, fg=MUTED, anchor="w", font=(MONO, 9),
                 padx=8).pack(side="bottom", fill="x")
        self.output = tk.Text(self, bg=BG, fg=TEXT, font=(MONO, 10), relief="flat", highlightthickness=0,
                              wrap="word", padx=10, pady=6, selectbackground=HOVER, state="disabled")
        scroll = tk.Scrollbar(self, command=self.output.yview, bg=ALT, troughcolor=BG)
        self.output.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.output.pack(fill="both", expand=True)
        for name, (color, bold) in TAGS.items():
            self.output.tag_configure(name, foreground=color, font=(MONO, 10, "bold") if bold else (MONO, 10))
        ctx.set_title(title)
        self.after(120, self._poll)

    # --- construction du formulaire ---------------------------------------------------------
    def entry(self, label: str, default: str = "", width: int = 46, browse: str | None = None,
              show: str = "") -> tk.StringVar:
        row = tk.Frame(self.form, bg=BG)
        row.pack(fill="x", pady=2)
        tk.Label(row, text=label, bg=BG, fg=TEXT, width=16, anchor="w", font=(MONO, 10)).pack(side="left")
        variable = tk.StringVar(value=default)
        tk.Entry(row, textvariable=variable, show=show, bg=ALT, fg=TEXT, insertbackground=ACCENT, relief="flat",
                 font=(MONO, 10), width=width).pack(side="left", fill="x", expand=True)
        if browse:
            def choose() -> None:
                picked = (filedialog.askdirectory(parent=self) if browse == "dir"
                          else filedialog.askopenfilename(parent=self))
                if picked:
                    variable.set(picked)
            tk.Button(row, text="…", command=choose, bg=ALT, fg=TEXT, relief="flat", activebackground=HOVER,
                      activeforeground=TEXT, font=(MONO, 10), padx=8).pack(side="left", padx=(4, 0))
        return variable

    def button(self, label: str, command: Callable[[], None], primary: bool = False) -> tk.Button:
        widget = tk.Button(self.buttons, text=label, command=command, relief="flat", font=(MONO, 10, "bold" if primary else "normal"),
                           bg=ACCENT if primary else ALT, fg=BG if primary else TEXT, activebackground=HOVER,
                           activeforeground=TEXT, padx=10)
        widget.pack(side="left", padx=(0, 6))
        return widget

    def note(self, text: str) -> None:
        label = tk.Label(self.form, text=text, bg=BG, fg=MUTED, font=(MONO, 9), justify="left", wraplength=600,
                         anchor="w")
        label.pack(fill="x", pady=(0, 4))
        label.bind("<Configure>", lambda event: label.configure(wraplength=max(200, event.width - 8)))

    # --- sortie --------------------------------------------------------------------------------
    def clear(self) -> None:
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")

    def write(self, text: str, tag: str = "") -> None:
        self.output.configure(state="normal")
        self.output.insert("end", text, tag)
        self.output.see("end")
        self.output.configure(state="disabled")

    def text_content(self) -> str:
        return self.output.get("1.0", "end-1c")

    # --- travail en fil ---------------------------------------------------------------------------
    def run_async(self, work: Callable[[], Any], done: Callable[[Any], None], label: str = "travail en cours…") -> None:
        if self.busy:
            self.status.set("une opération est déjà en cours")
            return
        self.busy = True
        self.cancel_event.clear()
        self.status.set(label)

        def target() -> None:
            try:
                self._results.put((done, work(), None))
            except Exception as error:  # remonté à l'écran, jamais perdu
                self._results.put((done, None, error))

        threading.Thread(target=target, daemon=True).start()

    def _poll(self) -> None:
        try:
            while True:
                done, value, error = self._results.get_nowait()
                self.busy = False
                if error is not None:
                    self.write(f"\nErreur : {error}\n", "bad")
                    self.status.set("terminé avec une erreur")
                else:
                    try:
                        done(value)
                    except Exception as failure:  # l'outil doit rester utilisable
                        self.write(f"\nErreur d'affichage : {failure}\n", "bad")
        except queue.Empty:
            pass
        if self.busy and self.progress_text:
            self.status.set(self.progress_text)
        if not self.closed:
            self.after(120, self._poll)

    def cleanup(self) -> None:
        self.closed = True
        self.cancel_event.set()

    def cancel(self) -> None:
        self.cancel_event.set()
        self.status.set("annulation demandée…")

    def focus_main(self) -> None:
        self.output.focus_set()
