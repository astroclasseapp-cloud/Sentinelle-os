"""Horloge : heure analogique, chronomètre, minuteur."""

from __future__ import annotations

import math
import time
import tkinter as tk
from tkinter import ttk

from ..style import init_app


class Clock:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Horloge")
        self.c = self.theme.colors
        self.root.geometry("420x520")
        tabs = ttk.Notebook(self.root)
        tabs.pack(fill="both", expand=True)
        self.face = tk.Canvas(tabs, bg=self.c["bg"], highlightthickness=0)
        tabs.add(self.face, text="Heure")
        stop = ttk.Frame(tabs)
        tabs.add(stop, text="Chronomètre")
        timer = ttk.Frame(tabs)
        tabs.add(timer, text="Minuteur")
        self.sw_label = tk.Label(stop, text="00:00.0", font=self.theme.fonts["huge"], bg=self.c["bg"], fg=self.c["text"])
        self.sw_label.pack(pady=40)
        self.sw_start: float | None = None
        self.sw_elapsed = 0.0
        row = ttk.Frame(stop)
        row.pack()
        ttk.Button(row, text="Démarrer / Pause", style="Accent.TButton", command=self.sw_toggle).pack(side="left", padx=4)
        ttk.Button(row, text="Réinitialiser", command=self.sw_reset).pack(side="left", padx=4)
        self.minutes = tk.IntVar(value=5)
        tk.Spinbox(timer, from_=1, to=180, textvariable=self.minutes, width=5, font=self.theme.fonts["big"]).pack(pady=30)
        self.tm_label = tk.Label(timer, text="", font=self.theme.fonts["huge"], bg=self.c["bg"], fg=self.c["text"])
        self.tm_label.pack()
        ttk.Button(timer, text="Démarrer", style="Accent.TButton", command=self.tm_start).pack(pady=10)
        self.tm_end: float | None = None
        self.tick()

    def tick(self) -> None:
        self._draw_face()
        now = time.monotonic()
        if self.sw_start is not None:
            self._sw_show(self.sw_elapsed + now - self.sw_start)
        if self.tm_end is not None:
            left = self.tm_end - now
            if left <= 0:
                self.tm_label.configure(text="Terminé !")
                self.tm_end = None
                self.root.bell()
                try:
                    open("/run/sentinelle-notify", "w", encoding="utf-8").write('{"app":"Horloge","summary":"Minuteur terminé","body":""}\n')
                except OSError:
                    pass
            else:
                self.tm_label.configure(text=f"{int(left) // 60:02d}:{int(left) % 60:02d}")
        self.root.after(100, self.tick)

    def _draw_face(self) -> None:
        cv = self.face
        cv.delete("all")
        w, h = cv.winfo_width() or 400, cv.winfo_height() or 400
        cx, cy, r = w / 2, h / 2 - 20, min(w, h) / 2 - 40
        cv.create_oval(cx - r, cy - r, cx + r, cy + r, outline=self.theme.accent, width=4)
        t = time.localtime()
        for value, length, width in (((t.tm_hour % 12 + t.tm_min / 60) * 5, .5, 6), (t.tm_min + t.tm_sec / 60, .75, 4), (t.tm_sec, .9, 2)):
            ang = math.radians(value * 6 - 90)
            cv.create_line(cx, cy, cx + math.cos(ang) * r * length, cy + math.sin(ang) * r * length, fill=self.c["text"], width=width, capstyle="round")
        cv.create_text(cx, cy + r + 30, text=time.strftime("%H:%M:%S  -  %A %d %B"), fill=self.c["text"], font=self.theme.fonts["bold"])

    def _sw_show(self, value: float) -> None:
        self.sw_label.configure(text=f"{int(value) // 60:02d}:{value % 60:04.1f}")

    def sw_toggle(self) -> None:
        if self.sw_start is None:
            self.sw_start = time.monotonic()
        else:
            self.sw_elapsed += time.monotonic() - self.sw_start
            self.sw_start = None

    def sw_reset(self) -> None:
        self.sw_start, self.sw_elapsed = None, 0.0
        self._sw_show(0)

    def tm_start(self) -> None:
        self.tm_end = time.monotonic() + max(1, self.minutes.get()) * 60


def run(arg: str = "") -> None:
    Clock().root.mainloop()
