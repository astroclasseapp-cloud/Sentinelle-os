"""Décor animé : pluie hexadécimale et titre dessiné en pixels."""

from __future__ import annotations

import random
import tkinter as tk

# Police 5x7 dessinée à la main, seulement pour les lettres du titre.
GLYPHS = {
    "S": ("01111", "10000", "10000", "01110", "00001", "00001", "11110"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "N": ("10001", "11001", "11001", "10101", "10011", "10011", "10001"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "I": ("11111", "00100", "00100", "00100", "00100", "00100", "11111"),
    "L": ("10000", "10000", "10000", "10000", "10000", "10000", "11111"),
}
SHADES = ("#ffffff", "#6cc4ff", "#1e9bf0", "#126aa8", "#0b446c", "#072a44")


class HackerBanner(tk.Canvas):
    HEIGHT = 92
    STEP_X = 16
    STEP_Y = 13
    PIXEL = 8

    def __init__(self, parent: tk.Widget, font: str, title: str = "SENTINELLE") -> None:
        super().__init__(
            parent, height=self.HEIGHT, bg="#000000",
            highlightthickness=1, highlightbackground="#1e9bf0",
        )
        self.font = (font, 8)
        self.title = title
        self.enabled = True
        self.slow = False  # animation ralentie pendant une analyse
        self.columns: list[tuple[list[int], list[int]]] = []
        self._job: str | None = None
        self.bind("<Configure>", self._build)
        self.bind("<Destroy>", self._cancel)
        self._tick()

    def _build(self, event: tk.Event) -> None:
        self.delete("all")
        self.columns = []
        rows = self.HEIGHT // self.STEP_Y + 1
        for x in range(8, event.width, self.STEP_X):
            items = [
                self.create_text(x, 7 + row * self.STEP_Y, text="", font=self.font)
                for row in range(rows)
            ]
            # état : [position de la tête de la goutte]
            self.columns.append((items, [random.randint(-14, rows)]))
        self._draw_title(event.width)

    def _draw_title(self, width: int) -> None:
        size = self.PIXEL
        total = len(self.title) * 6 * size - size
        left = (width - total) // 2
        top = (self.HEIGHT - 7 * size) // 2 + 1
        self.create_rectangle(
            left - 18, top - 10, left + total + 18, top + 7 * size + 10,
            fill="#000000", outline="#1e9bf0",
        )
        for index, letter in enumerate(self.title):
            for row, line in enumerate(GLYPHS[letter]):
                for column, value in enumerate(line):
                    if value == "1":
                        x = left + (index * 6 + column) * size
                        y = top + row * size
                        self.create_rectangle(
                            x + 3, y + 3, x + size + 2, y + size + 2,
                            fill="#1e9bf0", outline="", tags="shadow",
                        )
                        self.create_rectangle(
                            x, y, x + size - 1, y + size - 1,
                            tags="letter",
                            fill="#ffffff", outline="",
                        )
        self.tag_raise("letter")

    def toggle(self) -> bool:
        self.enabled = not self.enabled
        if not self.enabled:
            for items, _head in self.columns:
                for item in items:
                    self.itemconfigure(item, text="")
        return self.enabled

    def _tick(self) -> None:
        if self.enabled:
            for items, head in self.columns:
                head[0] += 1
                if head[0] - len(SHADES) > len(items):
                    head[0] = random.randint(-14, 0)
                for row, item in enumerate(items):
                    age = head[0] - row
                    if age == 0:
                        self.itemconfigure(
                            item, text=random.choice("0123456789ABCDEF"), fill=SHADES[0]
                        )
                    elif 0 < age < len(SHADES):
                        self.itemconfigure(item, fill=SHADES[age])
                    elif age == len(SHADES):
                        self.itemconfigure(item, text="")
        self._job = self.after(350 if self.slow else 110, self._tick)

    def _cancel(self, _event: tk.Event | None = None) -> None:
        if self._job is not None:
            self.after_cancel(self._job)
            self._job = None


class Win11Header(tk.Frame):
    """En-tête du thème Windows 11 : bouclier, nom et état de protection (remplace la pluie hexadécimale)."""

    def __init__(self, parent: tk.Widget) -> None:
        super().__init__(parent, bg="#2b2b2b", highlightthickness=1, highlightbackground="#3b3b3b")
        self.enabled = True
        self.slow = False
        self._image = None
        try:
            from PIL import ImageTk
            from winos import render
            self._image = ImageTk.PhotoImage(render.icon("shield", 64))
        except Exception:  # hors Sentinelle OS : pas d'icône, le texte suffit
            self._image = None
        if self._image is not None:
            tk.Label(self, image=self._image, bg="#2b2b2b").pack(side="left", padx=(16, 12), pady=10)
        box = tk.Frame(self, bg="#2b2b2b")
        box.pack(side="left", pady=10)
        tk.Label(box, text="Sécurité Sentinelle", bg="#2b2b2b", fg="#ffffff", font=("Inter", 18, "bold")).pack(anchor="w")
        tk.Label(box, text="Protection antivirus et contre les menaces", bg="#2b2b2b", fg="#b8b8b8", font=("Inter", 10)).pack(anchor="w")

    def toggle(self) -> bool:
        return True
