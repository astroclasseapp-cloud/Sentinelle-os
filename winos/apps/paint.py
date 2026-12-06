"""Paint : dessin au crayon/pinceau/gomme/formes avec couleurs, enregistrement en PostScript/PNG (si Pillow)."""

from __future__ import annotations

import tkinter as tk
from tkinter import colorchooser, filedialog, messagebox

from ..style import init_app


class Paint:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Paint")
        self.c = self.theme.colors
        self.root.geometry("900x620")
        self.tool = tk.StringVar(value="pen")
        self.color = "#000000"
        self.size = tk.IntVar(value=4)
        bar = tk.Frame(self.root, bg=self.c["surface2"])
        bar.pack(fill="x")
        for value, text in (("pen", "Crayon"), ("eraser", "Gomme"), ("line", "Ligne"), ("rect", "Rectangle"), ("oval", "Ovale")):
            tk.Radiobutton(bar, text=text, value=value, variable=self.tool, indicatoron=False, bg=self.c["surface2"], fg=self.c["text"],
                           selectcolor=self.theme.accent, relief="flat", padx=10, pady=6).pack(side="left", padx=2, pady=4)
        tk.Scale(bar, from_=1, to=40, orient="horizontal", variable=self.size, bg=self.c["surface2"], fg=self.c["text"], highlightthickness=0, length=120).pack(side="left", padx=8)
        self.swatch = tk.Label(bar, bg=self.color, width=4, cursor="hand2")
        self.swatch.pack(side="left", padx=4)
        self.swatch.bind("<Button-1>", lambda _e: self.pick())
        for text, cmd in (("Effacer", self.clear), ("Enregistrer", self.save)):
            tk.Button(bar, text=text, command=cmd, relief="flat", bg=self.c["surface2"], fg=self.c["text"]).pack(side="right", padx=4)
        self.canvas = tk.Canvas(self.root, bg="#ffffff", highlightthickness=0, cursor="crosshair")
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<ButtonPress-1>", self.down)
        self.canvas.bind("<B1-Motion>", self.move)
        self.canvas.bind("<ButtonRelease-1>", self.up)
        self.last: tuple[int, int] | None = None
        self.start: tuple[int, int] | None = None
        self.shape: int | None = None

    def pick(self) -> None:
        chosen = colorchooser.askcolor(color=self.color)[1]
        if chosen:
            self.color = chosen
            self.swatch.configure(bg=chosen)

    def down(self, e: tk.Event) -> None:
        self.last = self.start = (e.x, e.y)
        self.shape = None

    def move(self, e: tk.Event) -> None:
        tool, width = self.tool.get(), self.size.get()
        if tool in ("pen", "eraser") and self.last:
            color = "#ffffff" if tool == "eraser" else self.color
            self.canvas.create_line(*self.last, e.x, e.y, fill=color, width=width * (3 if tool == "eraser" else 1), capstyle="round", smooth=True)
            self.last = (e.x, e.y)
        elif self.start:
            if self.shape:
                self.canvas.delete(self.shape)
            draw = {"line": self.canvas.create_line, "rect": self.canvas.create_rectangle, "oval": self.canvas.create_oval}[tool]
            kwargs = {"fill": self.color} if tool == "line" else {"outline": self.color}
            self.shape = draw(*self.start, e.x, e.y, width=width, **kwargs)

    def up(self, _e: tk.Event) -> None:
        self.last = self.start = self.shape = None

    def clear(self) -> None:
        self.canvas.delete("all")

    def save(self) -> None:
        name = filedialog.asksaveasfilename(defaultextension=".ps", filetypes=[("PostScript", "*.ps"), ("PNG", "*.png")])
        if not name:
            return
        try:
            self.canvas.postscript(file=name if name.endswith(".ps") else name + ".ps", colormode="color")
            if name.endswith(".png"):
                from PIL import Image
                Image.open(name + ".ps").save(name)
        except (OSError, ImportError, tk.TclError) as exc:
            messagebox.showerror("Paint", f"Enregistrement impossible : {exc}")


def run(arg: str = "") -> None:
    Paint().root.mainloop()
