"""Pense-bêtes : notes jaunes enregistrées automatiquement dans ~/.config/sentinelle/notes.json."""

from __future__ import annotations

import json
import tkinter as tk
from tkinter import messagebox

from ..style import CONFIG_DIR, init_app

FILE = CONFIG_DIR / "notes.json"
COLORS = ["#fff4a3", "#c7f0d8", "#cfe3ff", "#f9d3e6", "#e4d7ff"]


def load_notes() -> list[dict]:
    try:
        data = json.loads(FILE.read_text(encoding="utf-8"))
        return [{"text": str(n.get("text", "")), "color": str(n.get("color", COLORS[0]))} for n in data if isinstance(n, dict)]
    except (OSError, ValueError, TypeError):
        return []


def save_notes(notes: list[dict]) -> None:
    FILE.parent.mkdir(parents=True, exist_ok=True)
    temp = FILE.with_suffix(".tmp")
    temp.write_text(json.dumps(notes, ensure_ascii=False, indent=1), encoding="utf-8")
    temp.replace(FILE)


class Notes:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Pense-bêtes")
        self.c = self.theme.colors
        self.root.geometry("760x560")
        self.notes = load_notes() or [{"text": "", "color": COLORS[0]}]
        top = tk.Frame(self.root, bg=self.c["bg"])
        top.pack(fill="x", padx=14, pady=10)
        tk.Label(top, text="Pense-bêtes", bg=self.c["bg"], fg=self.c["text"], font=self.theme.fonts["title"]).pack(side="left")
        tk.Button(top, text="+ Nouvelle note", command=self.add, relief="flat", bg=self.theme.accent, fg="#ffffff", padx=12, pady=4).pack(side="right")
        self.area = tk.Frame(self.root, bg=self.c["bg"])
        self.area.pack(fill="both", expand=True, padx=10)
        self.widgets: list[tk.Text] = []
        self.draw()
        self.root.protocol("WM_DELETE_WINDOW", self.close)

    def draw(self) -> None:
        for child in self.area.winfo_children():
            child.destroy()
        self.widgets = []
        for i, note in enumerate(self.notes):
            card = tk.Frame(self.area, bg=note["color"], width=230, height=210)
            card.grid(row=i // 3, column=i % 3, padx=8, pady=8)
            card.grid_propagate(False)
            bar = tk.Frame(card, bg=note["color"])
            bar.pack(fill="x")
            tk.Button(bar, text="✕", relief="flat", bg=note["color"], fg="#555555", bd=0, command=lambda n=i: self.delete(n)).pack(side="right")
            tk.Button(bar, text="●", relief="flat", bg=note["color"], fg="#555555", bd=0, command=lambda n=i: self.recolor(n)).pack(side="right")
            text = tk.Text(card, bg=note["color"], fg="#202020", relief="flat", wrap="word", font=self.theme.fonts["body"], insertbackground="#202020", padx=8, pady=4)
            text.insert("1.0", note["text"])
            text.pack(fill="both", expand=True)
            text.bind("<KeyRelease>", lambda _e, n=i, t=text: self.edit(n, t))
            self.widgets.append(text)

    def edit(self, index: int, text: tk.Text) -> None:
        self.notes[index]["text"] = text.get("1.0", "end-1c")
        save_notes(self.notes)

    def add(self) -> None:
        if len(self.notes) >= 9:
            messagebox.showinfo("Pense-bêtes", "9 notes au maximum.")
            return
        self.notes.append({"text": "", "color": COLORS[len(self.notes) % len(COLORS)]})
        save_notes(self.notes)
        self.draw()

    def recolor(self, index: int) -> None:
        current = COLORS.index(self.notes[index]["color"]) if self.notes[index]["color"] in COLORS else 0
        self.notes[index]["color"] = COLORS[(current + 1) % len(COLORS)]
        save_notes(self.notes)
        self.draw()

    def delete(self, index: int) -> None:
        if self.notes[index]["text"].strip() and not messagebox.askyesno("Pense-bêtes", "Supprimer cette note ?"):
            return
        del self.notes[index]
        save_notes(self.notes)
        self.draw()

    def close(self) -> None:
        for i, widget in enumerate(self.widgets):
            if i < len(self.notes):
                self.notes[i]["text"] = widget.get("1.0", "end-1c")
        save_notes(self.notes)
        self.root.destroy()


def run(arg: str = "") -> None:
    Notes().root.mainloop()
