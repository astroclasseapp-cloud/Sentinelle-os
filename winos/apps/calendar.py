"""Calendrier : vue mensuelle avec événements enregistrés dans ~/.config/sentinelle/calendar.json."""

from __future__ import annotations

import calendar as cal
import json
import time
import tkinter as tk
from pathlib import Path
from tkinter import simpledialog

from ..style import CONFIG_DIR, init_app

FILE = CONFIG_DIR / "calendar.json"


def load_events() -> dict[str, list[str]]:
    try:
        data = json.loads(FILE.read_text(encoding="utf-8"))
        return {str(k): [str(x) for x in v] for k, v in data.items()} if isinstance(data, dict) else {}
    except (OSError, ValueError, AttributeError):
        return {}


def save_events(events: dict[str, list[str]]) -> None:
    FILE.parent.mkdir(parents=True, exist_ok=True)
    FILE.write_text(json.dumps(events, ensure_ascii=False, indent=1), encoding="utf-8")


class Calendar:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Calendrier")
        self.c = self.theme.colors
        self.root.geometry("760x600")
        now = time.localtime()
        self.year, self.month = now.tm_year, now.tm_mon
        self.events = load_events()
        head = tk.Frame(self.root, bg=self.c["bg"])
        head.pack(fill="x", padx=14, pady=10)
        tk.Button(head, text="◀", command=lambda: self.shift(-1), relief="flat", bg=self.c["surface2"], fg=self.c["text"]).pack(side="left")
        self.title = tk.Label(head, bg=self.c["bg"], fg=self.c["text"], font=self.theme.fonts["title"], width=20)
        self.title.pack(side="left")
        tk.Button(head, text="▶", command=lambda: self.shift(1), relief="flat", bg=self.c["surface2"], fg=self.c["text"]).pack(side="left")
        self.grid_frame = tk.Frame(self.root, bg=self.c["bg"])
        self.grid_frame.pack(fill="both", expand=True, padx=14, pady=6)
        self.draw()

    def shift(self, delta: int) -> None:
        self.month += delta
        if self.month < 1:
            self.month, self.year = 12, self.year - 1
        elif self.month > 12:
            self.month, self.year = 1, self.year + 1
        self.draw()

    def draw(self) -> None:
        for child in self.grid_frame.winfo_children():
            child.destroy()
        self.title.configure(text=f"{cal.month_name[self.month].capitalize()} {self.year}")
        today = time.localtime()
        for col, name in enumerate(("Lun", "Mar", "Mer", "Jeu", "Ven", "Sam", "Dim")):
            self.grid_frame.columnconfigure(col, weight=1)
            tk.Label(self.grid_frame, text=name, bg=self.c["bg"], fg=self.c["sub"]).grid(row=0, column=col)
        for r, week in enumerate(cal.monthcalendar(self.year, self.month), start=1):
            self.grid_frame.rowconfigure(r, weight=1)
            for col, day in enumerate(week):
                if not day:
                    continue
                key = f"{self.year:04d}-{self.month:02d}-{day:02d}"
                is_today = (self.year, self.month, day) == (today.tm_year, today.tm_mon, today.tm_mday)
                cell = tk.Label(self.grid_frame, text=str(day) + ("\n" + "\n".join(self.events.get(key, [])[:2]) if key in self.events else ""),
                                anchor="nw", justify="left", bg=self.theme.accent if is_today else self.c["surface"], fg="#ffffff" if is_today else self.c["text"],
                                relief="flat", padx=6, pady=4, cursor="hand2")
                cell.grid(row=r, column=col, sticky="nsew", padx=1, pady=1)
                cell.bind("<Button-1>", lambda _e, k=key: self.add(k))

    def add(self, key: str) -> None:
        text = simpledialog.askstring("Événement", f"Événement du {key} (vide = supprimer tout) :", parent=self.root)
        if text is None:
            return
        if text.strip():
            self.events.setdefault(key, []).append(text.strip()[:80])
        else:
            self.events.pop(key, None)
        save_events(self.events)
        self.draw()


def run(arg: str = "") -> None:
    Calendar().root.mainloop()
