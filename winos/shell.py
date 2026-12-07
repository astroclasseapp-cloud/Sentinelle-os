"""Shell « Windows 11 » de Sentinelle OS : bureau, barre des tâches, menu Démarrer, centre de notifications,
réglages rapides, toasts. Tout le visuel vient de `render` (Pillow) : icônes anti-crénelées, verre dépoli,
coins arrondis. Les applications sont des processus séparés (`python3 -m winos.apps <nom>`).
"""

from __future__ import annotations

import calendar
import os
import threading
import subprocess
import sys
import time
import tkinter as tk
from pathlib import Path

from PIL import ImageTk

from . import notifyd, render
from .catalog import APPS, App, installed_windows_programs, launch
from .style import init_app, load_config, save_config

BAR_H = 48
IGNORED_TITLES = {"stalonetray", "sentinelle-desktop", "sentinelle-taskbar", "Bureau", "taskbar"}
CLASS_ICONS = {"epiphany": "browser", "firefox": "browser", "codium": "code", "vscodium": "code", "libreoffice": "office",
               "mpv": "media", "wine": "installer"}


def hex_rgba(color: str, alpha: int = 255) -> tuple[int, int, int, int]:
    color = color.lstrip("#")
    return int(color[0:2], 16), int(color[2:4], 16), int(color[4:6], 16), alpha


def list_windows() -> list[tuple[str, str, str]]:
    """Fenêtres ouvertes : (id, classe, titre) via wmctrl -lx ; vide si l'outil manque."""
    try:
        out = subprocess.run(["wmctrl", "-lx"], capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    windows = []
    for line in out.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 5 or parts[1] == "-1":
            continue
        rest = parts[4].split(None, 1)  # « machine titre »
        title = rest[1].strip() if len(rest) > 1 else parts[4].strip()
        if title in IGNORED_TITLES or parts[2].lower().startswith("stalonetray"):
            continue
        windows.append((parts[0], parts[2], title))
    return windows


class Shell:
    def __init__(self) -> None:
        self.config = load_config()
        self.root = tk.Tk()
        self.theme = init_app(self.root, "sentinelle-desktop")
        self.c = self.theme.colors
        self.width = self.root.winfo_screenwidth()
        self.height = self.root.winfo_screenheight()
        self.images: dict[str, ImageTk.PhotoImage] = {}      # références Tk (sinon l'image disparaît)
        self.popup: tk.Toplevel | None = None
        self.popup_kind = ""
        self.notifications: list[dict] = []
        self.search_var = tk.StringVar()
        self.wall = self._load_wallpaper()
        self._build_desktop()
        self._build_taskbar()
        self.daemon = notifyd.start(self._on_notification)
        self.root.bind_all("<Escape>", lambda _e: self.close_popup())
        self.root.bind_all("<Super_L>", lambda _e: self.toggle("start"))
        self.root.bind_all("<Control-Escape>", lambda _e: self.toggle("start"))
        self.root.after(800, self._take_focus)
        self.root.after(1500, self._tick)
        self.root.after(30000, self._auto_update_check)

    def _load_wallpaper(self):
        """Fond choisi dans les Paramètres : style généré, ou image perso recadrée pour remplir l'écran."""
        if self.config.get("wallpaper") == "image" and self.config.get("wallpaper_file"):
            try:
                from PIL import Image, ImageOps
                with Image.open(self.config["wallpaper_file"]) as img:
                    return ImageOps.fit(img.convert("RGB"), (self.width, self.height), Image.LANCZOS)
            except (OSError, ValueError):
                pass
        return render.wallpaper(self.width, self.height, self.config.get("wallpaper", "bloom") if self.config.get("wallpaper") != "image" else "bloom", self.theme.accent)

    # ------------------------------------------------------------------ images
    def photo(self, key: str, image) -> ImageTk.PhotoImage:
        photo = ImageTk.PhotoImage(image)
        self.images[key] = photo
        return photo

    def icon(self, name: str, size: int) -> ImageTk.PhotoImage:
        key = f"icon:{name}:{size}"
        if key not in self.images:
            self.images[key] = ImageTk.PhotoImage(render.icon(name, size))
        return self.images[key]

    # ------------------------------------------------------------------ bureau
    def _build_desktop(self) -> None:
        self.root.geometry(f"{self.width}x{self.height - BAR_H}+0+0")
        try:
            self.root.attributes("-type", "desktop")
        except tk.TclError:
            pass
        self.canvas = tk.Canvas(self.root, highlightthickness=0, bd=0, background=self.c["bg"])
        self.canvas.pack(fill="both", expand=True)
        self.canvas.create_image(0, 0, anchor="nw", image=self.photo("wall", self.wall.crop((0, 0, self.width, self.height - BAR_H))))
        self.canvas.bind("<Button-1>", lambda _e: self.close_popup())
        self.canvas.bind("<Button-3>", self._desktop_menu)
        self._place_desktop_icons()

    def _place_desktop_icons(self) -> None:
        self.canvas.delete("dicon")
        items = [("Ce PC", "pc", "explorer"), ("Corbeille", "trash", "explorer:trash"), ("Sentinelle", "shield", "sentinelle"),
                 ("Terminal", "terminal", "terminal"), ("Installer un\nprogramme", "installer", "installer")]
        for i, (label, name, target) in enumerate(items):
            x, y = 52, 20 + i * 100
            tag = f"dicon{i}"
            self.canvas.create_rectangle(x - 36, y - 6, x + 36, y + 82, outline="", fill="", tags=("dicon", tag))
            hover = self.canvas.create_image(x, y + 38, image=self.photo(f"hov{i}", render.overlay((76, 90), 6, (255, 255, 255, 36))), state="hidden", tags=("dicon", tag))
            self.canvas.create_image(x, y + 22, image=self.photo(f"di{i}", render.icon_with_shadow(name, 44)), tags=("dicon", tag))
            self.canvas.create_text(x + 1, y + 63, text=label, fill="#000000", font=self.theme.fonts["small"], justify="center", tags=("dicon", tag))
            self.canvas.create_text(x, y + 62, text=label, fill="#ffffff", font=self.theme.fonts["small"], justify="center", tags=("dicon", tag))
            self.canvas.tag_bind(tag, "<Enter>", lambda _e, h=hover: self.canvas.itemconfigure(h, state="normal"))
            self.canvas.tag_bind(tag, "<Leave>", lambda _e, h=hover: self.canvas.itemconfigure(h, state="hidden"))
            self.canvas.tag_bind(tag, "<Double-Button-1>", lambda _e, t=target: self.run(t))

    def _desktop_menu(self, event: tk.Event) -> None:
        self.close_popup()
        menu = tk.Menu(self.root, tearoff=0, bd=0, font=self.theme.fonts["body"])
        menu.add_command(label="Actualiser", command=self._place_desktop_icons)
        menu.add_command(label="Nouveau dossier", command=self._new_folder)
        menu.add_separator()
        menu.add_command(label="Ouvrir un terminal ici", command=lambda: self.run("terminal"))
        menu.add_command(label="Personnaliser", command=lambda: self.run("settings:personalisation"))
        menu.tk_popup(event.x_root, event.y_root)

    def _new_folder(self) -> None:
        base = Path.home() / "Bureau"
        base.mkdir(exist_ok=True)
        n = 0
        while True:
            target = base / ("Nouveau dossier" + (f" ({n})" if n else ""))
            if not target.exists():
                target.mkdir()
                return
            n += 1

    # ------------------------------------------------------------------ barre des tâches
    def _build_taskbar(self) -> None:
        self.bar = tk.Toplevel(self.root)
        self.bar.title("sentinelle-taskbar")
        self.bar.overrideredirect(True)
        self.bar.geometry(f"{self.width}x{BAR_H}+0+{self.height - BAR_H}")
        try:
            self.bar.attributes("-type", "dock")
        except tk.TclError:
            pass
        self.bar_canvas = tk.Canvas(self.bar, height=BAR_H, highlightthickness=0, bd=0, background=self.c["taskbar"])
        self.bar_canvas.pack(fill="both", expand=True)
        glass = render.acrylic(self.wall, (0, self.height - BAR_H, self.width, self.height), self.c["taskbar"], 0.84, radius=0, border=None, blur=24)
        self.bar_bg = self.photo("barbg", glass.convert("RGB"))
        self.bar_canvas.bind("<Button-3>", self._bar_menu)
        self._draw_taskbar()
        self.bar.lift()

    def _draw_taskbar(self) -> None:
        cv = self.bar_canvas
        cv.delete("all")
        cv.create_image(0, 0, anchor="nw", image=self.bar_bg)
        cv.create_line(0, 0, self.width, 0, fill=self.c["border"])
        windows = list_windows()
        pinned = [a for a in self.config.get("pinned", []) if a in APPS]
        slots: list[tuple[str, str]] = [("start", "start"), ("search", "search")] + [(a, a) for a in pinned]
        pinned_titles = {APPS[a].title.lower() for a in pinned}
        extras = [(wid, cls, title) for wid, cls, title in windows if not any(t in title.lower() for t in pinned_titles)]
        total = (len(slots) + len(extras)) * 48
        x = (self.width - total) / 2 if self.config.get("taskbar_center", True) else 6
        for key, kind in slots:
            self._slot(cv, x, key, kind, windows)
            x += 48
        for wid, cls, title in extras:
            icon = next((v for k, v in CLASS_ICONS.items() if k in cls.lower()), "file")
            self._window_slot(cv, x, wid, icon, title)
            x += 48
        self._tray(cv)

    def _hover_rect(self, cv: tk.Canvas, x: float, tag: str) -> None:
        item = cv.create_image(x + 24, 24, image=self.photo("barhover", render.overlay((42, 40), 6, (255, 255, 255, 26))), state="hidden", tags=tag)
        cv.tag_bind(tag, "<Enter>", lambda _e: cv.itemconfigure(item, state="normal"))
        cv.tag_bind(tag, "<Leave>", lambda _e: cv.itemconfigure(item, state="hidden"))

    def _slot(self, cv: tk.Canvas, x: float, key: str, kind: str, windows: list) -> None:
        tag = f"btn_{key}"
        self._hover_rect(cv, x, tag)
        if key == "start":
            cv.create_image(x + 24, 24, image=self.photo("startlogo", render.start_logo(26, self.theme.accent)), tags=tag)
            cv.tag_bind(tag, "<Button-1>", lambda _e: self.toggle("start"))
            return
        if key == "search":
            cv.create_image(x + 24, 24, image=self.photo("searchglyph", render.search_glyph(22, self.c["text"])), tags=tag)
            cv.tag_bind(tag, "<Button-1>", lambda _e: self.toggle("start", focus_search=True))
            return
        app = APPS[key]
        cv.create_image(x + 24, 23, image=self.icon(app.icon, 28), tags=tag)
        is_open = any(app.title.lower() in title.lower() or app.key in cls.lower() for _wid, cls, title in windows)
        if is_open:
            cv.create_image(x + 24, 44, image=self.photo("pill", render.overlay((16, 3), 1, hex_rgba(self.theme.accent))), tags=tag)
        cv.tag_bind(tag, "<Button-1>", lambda _e, a=key: self.run(a))

    def _window_slot(self, cv: tk.Canvas, x: float, wid: str, icon: str, title: str) -> None:
        tag = f"win_{wid}"
        self._hover_rect(cv, x, tag)
        cv.create_image(x + 24, 23, image=self.icon(icon, 28), tags=tag)
        cv.create_image(x + 24, 44, image=self.photo("pill", render.overlay((16, 3), 1, hex_rgba(self.theme.accent))), tags=tag)
        cv.tag_bind(tag, "<Button-1>", lambda _e: subprocess.Popen(["wmctrl", "-i", "-a", wid]))

    def _tray(self, cv: tk.Canvas) -> None:
        w = self.width
        now = time.localtime()
        cv.create_text(w - 16, 15, text=time.strftime("%H:%M", now), fill=self.c["text"], anchor="e", font=self.theme.fonts["small"], tags="clock")
        cv.create_text(w - 16, 33, text=time.strftime("%d/%m/%Y", now), fill=self.c["text"], anchor="e", font=self.theme.fonts["small"], tags="clock")
        cv.create_image(w - 112, 24, image=self.photo("bell", render.glyph("bell", 18, self.c["text"])), tags="clock")
        cv.tag_bind("clock", "<Button-1>", lambda _e: self.toggle("center"))
        for i, kind in enumerate(("wifi", "volume", "battery")):
            cv.create_image(w - 236 + i * 30, 24, image=self.photo(f"g{kind}", render.glyph(kind, 20, self.c["text"])), tags="qs")
        cv.tag_bind("qs", "<Button-1>", lambda _e: self.toggle("quick"))
        cv.create_text(w - 140, 24, text="FRA", fill=self.c["text"], font=self.theme.fonts["small"])
        cv.create_image(w - 272, 24, image=self.photo("chev", render.glyph("chevron", 16, self.c["text"])))
        if self.notifications:
            cv.create_image(w - 104, 11, image=self.photo("dot", render.circle_badge(10, self.theme.accent)))

    def _bar_menu(self, event: tk.Event) -> None:
        menu = tk.Menu(self.root, tearoff=0, bd=0)
        menu.add_command(label="Gestionnaire des tâches", command=lambda: self.run("taskmgr"))
        menu.add_command(label="Paramètres de la barre des tâches", command=lambda: self.run("settings:personalisation"))
        menu.tk_popup(event.x_root, event.y_root)

    # ------------------------------------------------------------------ fenêtres flottantes (verre dépoli)
    def _open_popup(self, kind: str, width: int, height: int, x: int, y: int) -> tuple[tk.Toplevel, tk.Canvas]:
        self.close_popup()
        win = tk.Toplevel(self.root)
        win.overrideredirect(True)
        win.geometry(f"{width}x{height}+{x}+{y}")
        canvas = tk.Canvas(win, width=width, height=height, highlightthickness=0, bd=0, background=self.c["menu"])
        canvas.pack()
        panel = render.acrylic(self.wall, (x, y, x + width, y + height), self.c["menu"], 0.86, radius=12, border="#ffffff", border_alpha=30)
        canvas.create_image(0, 0, anchor="nw", image=self.photo(f"pop_{kind}", render.over_background(panel, self.wall, (x, y))))
        self.popup, self.popup_kind = win, kind
        win.lift()
        win.focus_force()
        return win, canvas

    def close_popup(self) -> None:
        if self.popup is not None:
            try:
                self.popup.destroy()
            except tk.TclError:
                pass
        self.popup, self.popup_kind = None, ""

    def toggle(self, kind: str, focus_search: bool = False) -> None:
        if self.popup_kind == kind:
            self.close_popup()
        elif kind == "start":
            self._start_menu(focus_search)
        elif kind == "center":
            self._center()
        elif kind == "quick":
            self._quick()

    # ------------------------------------------------------------------ menu Démarrer
    def _start_menu(self, focus_search: bool = False) -> None:
        ww, wh = 640, 700
        x, y = (self.width - ww) // 2, self.height - BAR_H - wh - 12
        win, cv = self._open_popup("start", ww, wh, x, y)
        self.start_geo = (ww, wh)
        self.start_all = False
        cv.create_image(ww // 2, 46, image=self.photo("searchbox", render.overlay((ww - 72, 40), 20, (255, 255, 255, 30))))
        cv.create_image(52, 46, image=self.photo("sg", render.search_glyph(16, self.c["sub"])))
        entry = tk.Entry(win, textvariable=self.search_var, bg=self._entry_bg(), fg=self.c["text"], insertbackground=self.c["text"], relief="flat",
                         font=self.theme.fonts["body"], bd=0, highlightthickness=0)
        cv.create_window(72, 46, anchor="w", window=entry, width=ww - 140, height=26)
        self.search_var.set("")
        self.search_var.trace_add("write", lambda *_: self._refresh_start())
        entry.focus_force()
        self.start_canvas = cv
        self._refresh_start()
        cv.create_line(1, wh - 62, ww - 1, wh - 62, fill=self.c["border"])
        cv.create_image(48, wh - 36, image=self.photo("avatar", render.circle_badge(28, self.theme.accent)))
        cv.create_text(48, wh - 36, text="R", fill="#ffffff", font=self.theme.fonts["bold"])
        cv.create_text(74, wh - 36, text="Robin", fill=self.c["text"], anchor="w", font=self.theme.fonts["body"])
        power = cv.create_image(ww - 48, wh - 36, image=self.photo("pw", render.glyph("power", 22, self.c["text"])), tags="power")
        cv.tag_bind(power, "<Button-1>", self._power_menu)

    def _entry_bg(self) -> str:
        r, g, b = render.mix(self.c["menu"], "#ffffff", 0.10 if self.theme.mode == "dark" else 0.0)
        return "#%02x%02x%02x" % (r, g, b)

    def _refresh_start(self) -> None:
        if self.popup_kind != "start":
            return
        cv = self.start_canvas
        cv.delete("content")
        ww, wh = self.start_geo
        query = self.search_var.get().strip().lower()
        everything = list(APPS.values()) + installed_windows_programs()
        if query:
            cv.create_text(36, 96, text="Meilleurs résultats", fill=self.c["text"], anchor="w", font=self.theme.fonts["bold"], tags="content")
            hits = [a for a in everything if query in a.title.lower() or query in a.key.lower()][:9]
            for i, app in enumerate(hits):
                self._start_row(cv, app, 36, 116 + i * 52, ww - 72)
            if not hits:
                cv.create_text(36, 130, text="Aucun résultat.", fill=self.c["sub"], anchor="w", tags="content")
            return
        if self.start_all:
            self._start_all_apps(cv, ww)
            return
        cv.create_text(36, 96, text="Épinglé", fill=self.c["text"], anchor="w", font=self.theme.fonts["bold"], tags="content")
        self._start_button(cv, ww - 36, 96, "Toutes les applications  ›", lambda: self._set_all(True))
        pinned = [a for a in APPS.values() if a.start_pinned]
        for i, app in enumerate(pinned[:18]):
            self._start_tile(cv, app, 30 + (i % 6) * 96, 116 + (i // 6) * 92)
        top = 116 + 3 * 92 + 14
        cv.create_text(36, top, text="Recommandé", fill=self.c["text"], anchor="w", font=self.theme.fonts["bold"], tags="content")
        self._start_button(cv, ww - 36, top, "Plus  ›", lambda: self._set_all(True))
        recents = installed_windows_programs()[:4] + [APPS[k] for k in ("updates", "settings", "explorer", "taskmgr", "sysinfo", "weather") if k in APPS]
        subs = {"updates": "Récemment ajouté", "settings": "Personnaliser votre appareil", "explorer": "Vos fichiers", "taskmgr": "Surveiller le système",
                "sysinfo": "Informations sur l'appareil", "weather": "Prévisions"}
        for i, app in enumerate(recents[:6]):
            self._start_row(cv, app, 36 + (i % 2) * 290, top + 22 + (i // 2) * 52, 280, subs.get(app.key, "Programme Windows" if app.category == "Windows" else ""))

    def _set_all(self, value: bool) -> None:
        self.start_all = value
        self._refresh_start()

    def _start_button(self, cv: tk.Canvas, right: int, y: int, text: str, command) -> None:
        w = 24 + 7 * len(text)
        tag = f"btn_{abs(hash(text))}"
        cv.create_image(right - w // 2, y, image=self.photo(f"sbtn{w}", render.overlay((w, 26), 6, (255, 255, 255, 28))), tags=("content", tag))
        cv.create_text(right - w // 2, y, text=text, fill=self.c["text"], font=self.theme.fonts["small"], tags=("content", tag))
        cv.tag_bind(tag, "<Button-1>", lambda _e: command())

    def _start_all_apps(self, cv: tk.Canvas, ww: int) -> None:
        cv.create_text(36, 96, text="Toutes les applications", fill=self.c["text"], anchor="w", font=self.theme.fonts["bold"], tags="content")
        self._start_button(cv, ww - 36, 96, "‹  Retour", lambda: self._set_all(False))
        apps = sorted(list(APPS.values()) + installed_windows_programs(), key=lambda a: a.title.lower())
        letter, y, col = "", 124, 0
        for app in apps[:30]:
            if app.title[:1].upper() != letter:
                letter = app.title[:1].upper()
            self._start_row(cv, app, 36 + (col % 2) * 290, y + (col // 2) * 46, 280)
            col += 1

    def _start_tile(self, cv: tk.Canvas, app: App, x: int, y: int) -> None:
        tag = f"tile_{app.key}"
        hover = cv.create_image(x + 44, y + 40, image=self.photo("tilehover", render.overlay((88, 84), 8, (255, 255, 255, 30))), state="hidden", tags=("content", tag))
        cv.create_image(x + 44, y + 28, image=self.icon(app.icon, 34), tags=("content", tag))
        cv.create_text(x + 44, y + 66, text=app.title, fill=self.c["text"], font=self.theme.fonts["small"], width=84, justify="center", tags=("content", tag))
        cv.tag_bind(tag, "<Enter>", lambda _e: cv.itemconfigure(hover, state="normal"))
        cv.tag_bind(tag, "<Leave>", lambda _e: cv.itemconfigure(hover, state="hidden"))
        cv.tag_bind(tag, "<Button-1>", lambda _e, a=app: self._start_app(a))

    def _start_row(self, cv: tk.Canvas, app: App, x: int, y: int, width: int, sub: str = "") -> None:
        tag = f"row_{abs(hash((app.key, x, y)))}"
        hover = cv.create_image(x + width // 2, y + 22, image=self.photo(f"rowhover{width}", render.overlay((width, 44), 6, (255, 255, 255, 30))), state="hidden", tags=("content", tag))
        cv.create_image(x + 26, y + 22, image=self.icon(app.icon, 28), tags=("content", tag))
        cv.create_text(x + 54, y + (14 if sub else 22), text=app.title, fill=self.c["text"], anchor="w", font=self.theme.fonts["body"], tags=("content", tag))
        if sub:
            cv.create_text(x + 54, y + 31, text=sub, fill=self.c["sub"], anchor="w", font=self.theme.fonts["small"], tags=("content", tag))
        cv.tag_bind(tag, "<Enter>", lambda _e: cv.itemconfigure(hover, state="normal"))
        cv.tag_bind(tag, "<Leave>", lambda _e: cv.itemconfigure(hover, state="hidden"))
        cv.tag_bind(tag, "<Button-1>", lambda _e, a=app: self._start_app(a))

    def _start_app(self, app: App) -> None:
        self.close_popup()
        self.run(app.key)

    def _power_menu(self, event: tk.Event) -> None:
        menu = tk.Menu(self.root, tearoff=0, bd=0)
        menu.add_command(label="Redémarrer la session", command=lambda: self._power("session"))
        menu.add_command(label="Redémarrer", command=lambda: self._power("reboot"))
        menu.add_command(label="Arrêter", command=lambda: self._power("poweroff"))
        menu.tk_popup(event.x_root, event.y_root)

    def _power(self, action: str) -> None:
        try:
            Path("/run/sentinelle-action").write_text(action + "\n")
        except OSError:
            pass
        subprocess.Popen(["pkill", "-TERM", "-f", "Xorg"])
        self.root.after(200, self.root.quit)

    # ------------------------------------------------------------------ centre de notifications + calendrier
    def _center(self) -> None:
        ww, wh = 420, 600
        x, y = self.width - ww - 12, self.height - BAR_H - wh - 12
        _win, cv = self._open_popup("center", ww, wh, x, y)
        cv.create_text(24, 30, text="Notifications", fill=self.c["text"], anchor="w", font=self.theme.fonts["bold"])
        clear = cv.create_text(ww - 24, 30, text="Tout effacer", fill=self.theme.accent, anchor="e", font=self.theme.fonts["small"])
        cv.tag_bind(clear, "<Button-1>", lambda _e: (self.notifications.clear(), self.close_popup()))
        if not self.notifications:
            cv.create_text(ww // 2, 110, text="Aucune nouvelle notification", fill=self.c["sub"])
        for i, note in enumerate(self.notifications[:3]):
            top = 52 + i * 84
            cv.create_image(ww // 2, top + 38, image=self.photo(f"card{i}", render.overlay((ww - 36, 76), 8, (255, 255, 255, 22))))
            cv.create_text(34, top + 14, text=note.get("app", ""), fill=self.c["sub"], anchor="w", font=self.theme.fonts["small"])
            cv.create_text(34, top + 34, text=str(note.get("summary", ""))[:48], fill=self.c["text"], anchor="w", font=self.theme.fonts["bold"])
            cv.create_text(34, top + 54, text=str(note.get("body", ""))[:60], fill=self.c["sub"], anchor="w", font=self.theme.fonts["small"])
        self._calendar(cv, ww, wh)

    def _calendar(self, cv: tk.Canvas, ww: int, wh: int) -> None:
        today = time.localtime()
        top = wh - 250
        cv.create_line(20, top - 10, ww - 20, top - 10, fill=self.c["border"])
        cv.create_text(28, top + 8, text=time.strftime("%B %Y", today).capitalize(), fill=self.c["text"], anchor="w", font=self.theme.fonts["bold"])
        cell = (ww - 48) / 7
        for col, name in enumerate(("L", "M", "M", "J", "V", "S", "D")):
            cv.create_text(24 + cell * col + cell / 2, top + 36, text=name, fill=self.c["sub"], font=self.theme.fonts["small"])
        for r, week in enumerate(calendar.monthcalendar(today.tm_year, today.tm_mon)):
            for col, day in enumerate(week):
                if not day:
                    continue
                cx, cy = 24 + cell * col + cell / 2, top + 62 + r * 28
                if day == today.tm_mday:
                    cv.create_image(cx, cy, image=self.photo("today", render.circle_badge(24, self.theme.accent)))
                cv.create_text(cx, cy, text=str(day), fill="#ffffff" if day == today.tm_mday else self.c["text"], font=self.theme.fonts["small"])

    # ------------------------------------------------------------------ réglages rapides
    def _quick(self) -> None:
        ww, wh = 380, 330
        x, y = self.width - ww - 12, self.height - BAR_H - wh - 12
        _win, cv = self._open_popup("quick", ww, wh, x, y)
        tiles = [("Wi-Fi", "network", lambda: self.run("settings:reseau")), ("Bluetooth", "settings", lambda: self.run("settings:bluetooth")),
                 ("Sombre / clair", "photos", self._toggle_mode), ("Thème hacker", "terminal", lambda: self.switch_shell("hacker")),
                 ("Capture", "snip", lambda: self.run("snip")), ("Paramètres", "settings", lambda: self.run("settings"))]
        for i, (label, icon, cmd) in enumerate(tiles):
            tx, ty = 24 + (i % 3) * 114, 24 + (i // 3) * 82
            tag = f"qt{i}"
            cv.create_image(tx + 52, ty + 34, image=self.photo("qtile", render.overlay((104, 72), 8, (255, 255, 255, 34))), tags=tag)
            cv.create_image(tx + 52, ty + 24, image=self.icon(icon, 26), tags=tag)
            cv.create_text(tx + 52, ty + 54, text=label, fill=self.c["text"], font=self.theme.fonts["small"], width=96, justify="center", tags=tag)
            cv.tag_bind(tag, "<Button-1>", lambda _e, c=cmd: (self.close_popup(), c()))
        cv.create_text(28, 206, text="Volume", fill=self.c["text"], anchor="w", font=self.theme.fonts["small"])
        scale = tk.Scale(cv, from_=0, to=100, orient="horizontal", showvalue=False, bg=self._entry_bg(), troughcolor=self.c["surface2"],
                         highlightthickness=0, bd=0, sliderrelief="flat", command=self._set_volume, activebackground=self.theme.accent)
        scale.set(60)
        cv.create_window(28, 226, anchor="nw", window=scale, width=ww - 56, height=22)
        cv.create_text(28, 290, text="Sentinelle OS 1.3", fill=self.c["sub"], anchor="w", font=self.theme.fonts["small"])

    def _set_volume(self, value: str) -> None:
        try:
            subprocess.Popen(["amixer", "-q", "sset", "Master", f"{int(float(value))}%"], stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        except OSError:
            pass

    def _toggle_mode(self) -> None:
        self.config["mode"] = "light" if self.config.get("mode") == "dark" else "dark"
        save_config(self.config)
        os.execv(sys.executable, [sys.executable, "-m", "winos.shell"])

    def switch_shell(self, name: str) -> None:
        self.config["shell"] = name
        save_config(self.config)
        self._power("session")

    # ------------------------------------------------------------------ mises à jour automatiques
    def _auto_update_check(self) -> None:
        """Vérifie en arrière-plan (au démarrage puis toutes les 6 h) s'il existe une version plus récente et prévient par une notification."""
        self.root.after(6 * 3600 * 1000, self._auto_update_check)
        if not self.config.get("auto_update", True):
            return

        def work() -> None:
            from .apps import updates
            try:
                release = updates.fetch_latest(updates.configured_repo())
            except OSError:
                return  # pas de réseau ou aucune release publique : silence, on réessaiera
            tag = str(release.get("tag_name", ""))
            if tag and updates.is_newer(tag, updates.current_version()) and tag != self.config.get("update_notified"):
                self.config["update_notified"] = tag
                save_config(self.config)
                self._on_notification({"app": "Windows Update", "summary": "Mise à jour disponible",
                                       "body": f"Sentinelle OS {tag} est disponible. Ouvrez Mises à jour pour l'installer.", "timeout": 9000})
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------------ toasts
    def _on_notification(self, note: dict) -> None:
        self.root.after(0, lambda: self._toast(note))

    def _toast(self, note: dict) -> None:
        self.notifications.insert(0, note)
        del self.notifications[50:]
        if not self.config.get("notifications", True):
            return  # bannières désactivées dans les Paramètres : la notification reste dans le centre
        ww, wh = 372, 96
        x = self.width - ww - 14 - (432 if self.popup_kind == "center" else 0)
        y = self.height - BAR_H - wh - 14
        toast = tk.Toplevel(self.root)
        toast.overrideredirect(True)
        toast.attributes("-topmost", True)
        toast.geometry(f"{ww}x{wh}+{x}+{y}")
        cv = tk.Canvas(toast, width=ww, height=wh, highlightthickness=0, bd=0, background=self.c["menu"])
        cv.pack()
        panel = render.acrylic(self.wall, (x, y, x + ww, y + wh), self.c["menu"], 0.9, radius=10, border="#ffffff", border_alpha=34)
        cv.create_image(0, 0, anchor="nw", image=self.photo(f"toast{len(self.notifications)}", render.over_background(panel, self.wall, (x, y))))
        cv.create_text(18, 20, text=str(note.get("app") or "Notification"), fill=self.c["sub"], anchor="w", font=self.theme.fonts["small"])
        cv.create_text(18, 44, text=str(note.get("summary", ""))[:46], fill=self.c["text"], anchor="w", font=self.theme.fonts["bold"])
        cv.create_text(18, 68, text=str(note.get("body", ""))[:70], fill=self.c["sub"], anchor="w", font=self.theme.fonts["small"], width=ww - 36)
        cv.bind("<Button-1>", lambda _e: toast.destroy())
        toast.after(max(3500, int(note.get("timeout", 5000))), toast.destroy)

    # ------------------------------------------------------------------ divers
    def run(self, target: str) -> None:
        self.close_popup()
        started = launch(target)
        if started is None:
            from .errors import show_error
            if target.lower().endswith((".exe", ".msi", ".bat", ".lnk")) or target.startswith("wine:"):
                show_error("Programme Windows", "Impossible de lancer ce programme Windows.",
                           "Wine n'est pas installé ou le raccourci est invalide.", parent=self.root)
            else:
                show_error("Application introuvable", f"L'application « {target} » n'est pas disponible dans cette image.",
                           "Elle n'est pas installée (ou son lanceur est absent).", parent=self.root)
        self.root.after(900, self._draw_taskbar)

    def _take_focus(self) -> None:
        try:
            self.root.focus_force()
        except tk.TclError:
            pass

    def _signal_ready(self) -> None:
        """Dit à l'écran de chargement que la barre des tâches est dessinée."""
        self.root.update_idletasks()
        try:
            Path(os.environ.get("SENTINELLE_READY", "/run/sentinelle-ready")).write_text("1")
        except OSError:
            pass

    def _tick(self) -> None:
        try:
            self._draw_taskbar()
        finally:
            self.root.after(2000, self._tick)

    def mainloop(self) -> None:
        self.root.after(300, self._signal_ready)
        self.root.mainloop()


def main() -> None:
    Shell().mainloop()


if __name__ == "__main__":
    main()
