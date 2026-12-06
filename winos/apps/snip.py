"""Outil Capture d'écran : capture plein écran ou zone, enregistrée dans ~/Images/Captures (via scrot/import/Pillow)."""

from __future__ import annotations

import shutil
import subprocess
import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox

from ..style import init_app

OUT = Path.home() / "Images" / "Captures"


def capture(region: tuple[int, int, int, int] | None = None) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / time.strftime("Capture %Y-%m-%d %H-%M-%S.png")
    if shutil.which("import"):
        cmd = ["import", "-window", "root"] + (["-crop", f"{region[2] - region[0]}x{region[3] - region[1]}+{region[0]}+{region[1]}"] if region else []) + [str(target)]
        subprocess.run(cmd, check=True, timeout=15)
    else:
        from PIL import ImageGrab
        ImageGrab.grab(xdisplay=None, bbox=region).save(target)
    return target


class Snip:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Outil Capture d'écran")
        self.root.geometry("360x140")
        tk.Label(self.root, text="Que veux-tu capturer ?", bg=self.theme["bg"], fg=self.theme["text"], font=self.theme.fonts["bold"]).pack(pady=14)
        row = tk.Frame(self.root, bg=self.theme["bg"])
        row.pack()
        for text, cmd in (("Plein écran", self.full), ("Zone…", self.zone)):
            tk.Button(row, text=text, command=cmd, relief="flat", bg=self.theme.accent, fg="#ffffff", padx=14, pady=8).pack(side="left", padx=8)

    def _done(self, path: Path) -> None:
        self.root.deiconify()
        messagebox.showinfo("Capture d'écran", f"Enregistrée :\n{path}")

    def full(self) -> None:
        self.root.withdraw()
        self.root.after(500, lambda: self._safe(None))

    def _safe(self, region) -> None:
        try:
            self._done(capture(region))
        except (OSError, subprocess.SubprocessError, ImportError) as exc:
            self.root.deiconify()
            messagebox.showerror("Capture d'écran", f"Échec : {exc}")

    def zone(self) -> None:
        self.root.withdraw()
        overlay = tk.Toplevel()
        overlay.attributes("-fullscreen", True)
        overlay.attributes("-alpha", 0.3)
        cv = tk.Canvas(overlay, cursor="crosshair", bg="#000000", highlightthickness=0)
        cv.pack(fill="both", expand=True)
        state: dict = {}

        def down(e): state.update(x=e.x_root, y=e.y_root, rect=cv.create_rectangle(e.x, e.y, e.x, e.y, outline="#ffffff", width=2))
        def move(e): cv.coords(state["rect"], state["x"], state["y"], e.x, e.y) if "rect" in state else None

        def up(e):
            if "x" not in state:
                return
            box = (min(state["x"], e.x_root), min(state["y"], e.y_root), max(state["x"], e.x_root), max(state["y"], e.y_root))
            overlay.destroy()
            if box[2] - box[0] > 4 and box[3] - box[1] > 4:
                self.root.after(400, lambda: self._safe(box))
            else:
                self.root.deiconify()
        cv.bind("<ButtonPress-1>", down)
        cv.bind("<B1-Motion>", move)
        cv.bind("<ButtonRelease-1>", up)
        overlay.bind("<Escape>", lambda _e: (overlay.destroy(), self.root.deiconify()))


def run(arg: str = "") -> None:
    Snip().root.mainloop()
