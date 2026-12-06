"""Photos : visionneuse d'images (PNG/GIF/PPM natifs Tk ; JPEG/BMP/etc. via Pillow s'il est présent)."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

from ..style import init_app

EXT = {".png", ".gif", ".ppm", ".pgm", ".jpg", ".jpeg", ".bmp", ".webp"}


class Photos:
    def __init__(self, path: str = "") -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Photos")
        self.c = self.theme.colors
        self.root.geometry("900x640")
        self.files: list[Path] = []
        self.index = 0
        self.image = None
        bar = tk.Frame(self.root, bg=self.c["surface2"])
        bar.pack(fill="x")
        for text, cmd in (("Ouvrir…", self.open), ("◀", lambda: self.step(-1)), ("▶", lambda: self.step(1))):
            tk.Button(bar, text=text, command=cmd, relief="flat", bg=self.c["surface2"], fg=self.c["text"]).pack(side="left", padx=4, pady=4)
        self.canvas = tk.Canvas(self.root, bg="#111111", highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda _e: self.show())
        self.root.bind("<Left>", lambda _e: self.step(-1))
        self.root.bind("<Right>", lambda _e: self.step(1))
        if path:
            self.load(Path(path))

    def open(self) -> None:
        name = filedialog.askopenfilename(filetypes=[("Images", " ".join("*" + e for e in sorted(EXT))), ("Tous", "*")])
        if name:
            self.load(Path(name))

    def load(self, path: Path) -> None:
        folder = path.parent
        self.files = sorted(p for p in folder.iterdir() if p.suffix.lower() in EXT) if folder.is_dir() else [path]
        self.index = self.files.index(path) if path in self.files else 0
        self.show()

    def step(self, delta: int) -> None:
        if self.files:
            self.index = (self.index + delta) % len(self.files)
            self.show()

    def show(self) -> None:
        self.canvas.delete("all")
        if not self.files:
            self.canvas.create_text(self.canvas.winfo_width() // 2, self.canvas.winfo_height() // 2, text="Ouvre une image", fill="#aaaaaa")
            return
        path = self.files[self.index]
        self.root.title(f"{path.name} - Photos")
        w, h = max(self.canvas.winfo_width(), 100), max(self.canvas.winfo_height(), 100)
        try:
            from PIL import Image, ImageTk
            img = Image.open(path)
            img.thumbnail((w, h))
            self.image = ImageTk.PhotoImage(img)
        except ImportError:
            try:
                photo = tk.PhotoImage(file=str(path))
                factor = max(1, -(-max(photo.width() // w, photo.height() // h, 0) // 1) + 1) if photo.width() > w or photo.height() > h else 1
                self.image = photo.subsample(factor) if factor > 1 else photo
            except tk.TclError:
                messagebox.showerror("Photos", "Format non pris en charge sans Pillow.")
                return
        except OSError as exc:
            messagebox.showerror("Photos", str(exc))
            return
        self.canvas.create_image(w // 2, h // 2, image=self.image)


def run(arg: str = "") -> None:
    Photos(arg).root.mainloop()
