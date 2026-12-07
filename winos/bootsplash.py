"""Écran de chargement affiché par X pendant que le bureau démarre (évite l'écran noir entre le logo et la barre des tâches).

Lancé par start-session ; se ferme dès que le bureau a créé /run/sentinelle-ready, ou après 150 s au plus.
Uniquement tkinter : démarre en moins d'une seconde, avant le chargement du reste de winos.
"""

from __future__ import annotations

import os
import time
import tkinter as tk

READY_FILE = os.environ.get("SENTINELLE_READY", "/run/sentinelle-ready")
MAX_SECONDS = 150
BG = "#060810"
BLUE = "#2b8cf0"
MESSAGES = (
    (0, "Démarrage de Sentinelle OS…"),
    (12, "Chargement du bureau…"),
    (30, "Lecture du système depuis le disque…"),
    (60, "Presque prêt… (la première ouverture est plus lente)"),
)


def message_for(elapsed: float) -> str:
    text = MESSAGES[0][1]
    for start, label in MESSAGES:
        if elapsed >= start:
            text = label
    return text


def bar_position(elapsed: float, width: int, block: int) -> int:
    """Position du bloc de la barre indéterminée : va-et-vient régulier."""
    span = max(1, width - block)
    phase = (elapsed * 0.9) % 2.0
    return int(span * (phase if phase <= 1 else 2 - phase))


def run() -> None:
    root = tk.Tk()
    root.overrideredirect(True)
    width, height = root.winfo_screenwidth(), root.winfo_screenheight()
    root.geometry(f"{width}x{height}+0+0")
    root.configure(bg=BG, cursor="none")
    canvas = tk.Canvas(root, width=width, height=height, bg=BG, highlightthickness=0, cursor="none")
    canvas.pack()
    cx, cy = width // 2, height // 2
    size = max(60, height // 6)
    gap = size // 14
    cell = (size - gap) // 2
    x0, y0 = cx - size // 2, cy - height // 10 - size // 2
    for j in range(2):
        for i in range(2):
            canvas.create_rectangle(x0 + i * (cell + gap), y0 + j * (cell + gap), x0 + i * (cell + gap) + cell, y0 + j * (cell + gap) + cell, fill=BLUE, outline="")
    canvas.create_text(cx, cy + height // 14, text="Sentinelle OS", fill="#ebf0fa", font=("Inter", max(18, height // 28)))
    status = canvas.create_text(cx, cy + height // 5, text=MESSAGES[0][1], fill="#9aa7bd", font=("Inter", max(10, height // 62)))
    bar_w, bar_h = max(240, width // 5), 4
    bx, by = cx - bar_w // 2, cy + height // 4
    canvas.create_rectangle(bx, by, bx + bar_w, by + bar_h, fill="#1b2233", outline="")
    block = canvas.create_rectangle(bx, by, bx + bar_w // 4, by + bar_h, fill=BLUE, outline="")
    start = time.monotonic()

    def tick() -> None:
        elapsed = time.monotonic() - start
        if os.path.exists(READY_FILE) or elapsed > MAX_SECONDS:
            root.destroy()
            return
        pos = bar_position(elapsed, bar_w, bar_w // 4)
        canvas.coords(block, bx + pos, by, bx + pos + bar_w // 4, by + bar_h)
        canvas.itemconfigure(status, text=message_for(elapsed))
        root.after(40, tick)

    tick()
    root.mainloop()


if __name__ == "__main__":
    run()
