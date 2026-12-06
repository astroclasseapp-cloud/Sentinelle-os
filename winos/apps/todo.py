"""Tâches (To Do) : listes avec cases à cocher, date d'échéance et étoile « important », enregistrées localement."""

from __future__ import annotations

import json
import tkinter as tk
from datetime import date, datetime

from ..style import CONFIG_DIR, init_app

FILE = CONFIG_DIR / "todo.json"


def load() -> list[dict]:
    try:
        items = json.loads(FILE.read_text(encoding="utf-8"))
        return [{"title": str(i["title"])[:200], "done": bool(i.get("done")), "star": bool(i.get("star")), "due": str(i.get("due", ""))}
                for i in items if isinstance(i, dict) and "title" in i]
    except (OSError, ValueError, TypeError, KeyError):
        return []


def save(items: list[dict]) -> None:
    FILE.parent.mkdir(parents=True, exist_ok=True)
    FILE.write_text(json.dumps(items, ensure_ascii=False, indent=1), encoding="utf-8")


def parse_due(text: str) -> str:
    """'25/12' ou '25/12/2026' ou '2026-12-25' → 'AAAA-MM-JJ' ; '' si vide ; ValueError si invalide."""
    text = text.strip()
    if not text:
        return ""
    for fmt in ("%d/%m/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).date().isoformat()
        except ValueError:
            pass
    try:
        parsed = datetime.strptime(text, "%d/%m").date().replace(year=date.today().year)
        return parsed.isoformat()
    except ValueError as exc:
        raise ValueError("date invalide") from exc


class Todo:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Tâches")
        self.c = self.theme.colors
        self.root.geometry("620x620")
        self.items = load()
        self.filter = tk.StringVar(value="all")
        tk.Label(self.root, text="Ma journée", bg=self.c["bg"], fg=self.c["text"], font=self.theme.fonts["big"]).pack(anchor="w", padx=24, pady=(20, 4))
        tk.Label(self.root, text=date.today().strftime("%A %d %B"), bg=self.c["bg"], fg=self.c["sub"]).pack(anchor="w", padx=26)
        bar = tk.Frame(self.root, bg=self.c["bg"])
        bar.pack(fill="x", padx=24, pady=10)
        self.entry = tk.Entry(bar, bg=self.c["input"], fg=self.c["text"], insertbackground=self.c["text"], relief="flat", font=self.theme.fonts["body"])
        self.entry.pack(side="left", fill="x", expand=True, ipady=8)
        self.entry.bind("<Return>", lambda _e: self.add())
        self.due = tk.Entry(bar, width=11, bg=self.c["input"], fg=self.c["sub"], insertbackground=self.c["text"], relief="flat")
        self.due.insert(0, "jj/mm")
        self.due.pack(side="left", padx=6, ipady=8)
        tk.Button(bar, text="Ajouter", command=self.add, relief="flat", bg=self.theme.accent, fg="#ffffff", padx=14, pady=6).pack(side="left")
        filters = tk.Frame(self.root, bg=self.c["bg"])
        filters.pack(fill="x", padx=24)
        for value, text in (("all", "Toutes"), ("todo", "À faire"), ("star", "Importantes"), ("done", "Terminées")):
            tk.Radiobutton(filters, text=text, value=value, variable=self.filter, command=self.draw, indicatoron=False, relief="flat", bg=self.c["surface2"],
                           fg=self.c["text"], selectcolor=self.theme.accent, padx=10, pady=3).pack(side="left", padx=2)
        self.list = tk.Frame(self.root, bg=self.c["bg"])
        self.list.pack(fill="both", expand=True, padx=24, pady=10)
        self.draw()

    def add(self) -> None:
        title = self.entry.get().strip()
        if not title:
            return
        try:
            due = parse_due(self.due.get() if self.due.get() != "jj/mm" else "")
        except ValueError:
            self.due.configure(fg=self.c["danger"])
            return
        self.items.insert(0, {"title": title[:200], "done": False, "star": False, "due": due})
        save(self.items)
        self.entry.delete(0, "end")
        self.due.configure(fg=self.c["sub"])
        self.draw()

    def draw(self) -> None:
        for child in self.list.winfo_children():
            child.destroy()
        mode = self.filter.get()
        shown = [(i, it) for i, it in enumerate(self.items) if mode == "all" or (mode == "todo" and not it["done"]) or (mode == "star" and it["star"]) or (mode == "done" and it["done"])]
        if not shown:
            tk.Label(self.list, text="Rien ici pour l'instant.", bg=self.c["bg"], fg=self.c["sub"]).pack(pady=40)
        for i, item in shown[:14]:
            row = tk.Frame(self.list, bg=self.c["surface2"])
            row.pack(fill="x", pady=2)
            tk.Button(row, text="●" if item["done"] else "○", relief="flat", bd=0, bg=self.c["surface2"], fg=self.theme.accent, font=self.theme.fonts["icon"],
                      command=lambda n=i: self.toggle(n, "done")).pack(side="left", padx=10)
            text = tk.Label(row, text=item["title"], bg=self.c["surface2"], fg=self.c["sub"] if item["done"] else self.c["text"], anchor="w",
                            font=self.theme.fonts["body"])
            text.pack(side="left", fill="x", expand=True, pady=10)
            if item["due"]:
                overdue = item["due"] < date.today().isoformat() and not item["done"]
                tk.Label(row, text=item["due"][8:] + "/" + item["due"][5:7], bg=self.c["surface2"], fg=self.c["danger"] if overdue else self.c["sub"]).pack(side="left", padx=6)
            tk.Button(row, text="★" if item["star"] else "☆", relief="flat", bd=0, bg=self.c["surface2"], fg=self.c["warn"], command=lambda n=i: self.toggle(n, "star")).pack(side="left")
            tk.Button(row, text="✕", relief="flat", bd=0, bg=self.c["surface2"], fg=self.c["sub"], command=lambda n=i: self.remove(n)).pack(side="left", padx=8)

    def toggle(self, index: int, key: str) -> None:
        self.items[index][key] = not self.items[index][key]
        save(self.items)
        self.draw()

    def remove(self, index: int) -> None:
        del self.items[index]
        save(self.items)
        self.draw()


def run(arg: str = "") -> None:
    Todo().root.mainloop()
