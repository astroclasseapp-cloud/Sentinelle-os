"""Gestionnaire de fenêtres : flottantes ou en mosaïque, avec espaces de travail."""

from __future__ import annotations

import sys
import tkinter as tk
from typing import Any, Callable

from .layout import Rect, tile_layout
from .theme import ACCENT, ALT, BG, DIM, HOVER, MONO, MUTED, TEXT

MIN_WIDTH, MIN_HEIGHT = 320, 200


class WindowFrame(tk.Frame):
    """Une fenêtre de l'OS : barre de titre + zone de contenu."""

    def __init__(self, manager: "WindowManager", title: str, rect: Rect, workspace: int) -> None:
        super().__init__(
            manager.area, bg=BG, highlightthickness=1,
            highlightbackground=DIM, highlightcolor=ACCENT,
        )
        self.manager = manager
        self.title = title
        self.workspace = workspace
        self.rect = rect
        self.maximized = False
        self.minimized = False
        self.focused = False
        self.content: Any = None
        self.on_closed: Callable[[], None] | None = None
        self._drag: tuple[int, int] | None = None
        self._resize: tuple[int, int, int, int] | None = None

        self.bar = tk.Frame(self, bg=ALT, height=22)
        self.bar.pack(fill="x")
        self.bar.pack_propagate(False)
        self.title_label = tk.Label(
            self.bar, text=f" {title}", bg=ALT, fg=MUTED, font=(MONO, 9, "bold"), anchor="w",
        )
        self.title_label.pack(side="left", fill="x", expand=True)
        self.buttons: list[tk.Label] = []
        for text, command in (
            (" ✕ ", self.request_close),
            (" ▢ ", self.toggle_maximize),
            (" — ", self.minimize),
        ):
            button = tk.Label(self.bar, text=text, bg=ALT, fg=MUTED, font=(MONO, 9, "bold"), cursor="hand2")
            button.pack(side="right")
            button.bind("<Button-1>", lambda _e, c=command: (c(), "break")[1])
            button.bind("<Enter>", lambda _e, b=button: b.configure(bg=HOVER, fg=TEXT))
            button.bind("<Leave>", lambda _e, b=button: b.configure(bg=self.bar.cget("bg")))
            self.buttons.append(button)
        for widget in (self.bar, self.title_label):
            widget.bind("<ButtonPress-1>", self._start_drag)
            widget.bind("<B1-Motion>", self._drag_move)
            widget.bind("<ButtonRelease-1>", self._end_drag)
            widget.bind("<Double-Button-1>", lambda _e: self.toggle_maximize())

        self.body = tk.Frame(self, bg=BG)
        self.body.pack(fill="both", expand=True)
        self.grip = tk.Label(self, text="◢", bg=BG, fg=DIM, font=(MONO, 8), cursor="size_nw_se" if sys.platform == "win32" else "bottom_right_corner")
        self.grip.place(relx=1.0, rely=1.0, anchor="se")
        self.grip.bind("<ButtonPress-1>", self._start_resize)
        self.grip.bind("<B1-Motion>", self._resize_move)

    # --- état visuel --------------------------------------------------------
    def set_title(self, title: str) -> None:
        self.title = title
        self.title_label.configure(text=f" {title}")
        self.manager.changed()

    def set_focused(self, focused: bool) -> None:
        self.focused = focused
        color = ACCENT if focused else ALT
        self.bar.configure(bg=color)
        self.title_label.configure(bg=color, fg=BG if focused else MUTED)
        for button in self.buttons:
            button.configure(bg=color, fg=BG if focused else MUTED)
        self.configure(highlightbackground=ACCENT if focused else DIM)

    def focus_body(self) -> None:
        target = self.content
        try:
            if target is not None and hasattr(target, "focus_main"):
                target.focus_main()
            else:
                self.body.focus_set()
        except tk.TclError:
            pass

    # --- actions ------------------------------------------------------------
    def request_close(self) -> None:
        handler = getattr(self.content, "request_close", None)
        if callable(handler) and handler():
            return  # le contenu demandera lui-même la fermeture (confirmation, etc.)
        self.close_now()

    def close_now(self) -> None:
        self.manager.destroy_window(self)

    def toggle_maximize(self) -> None:
        self.maximized = not self.maximized
        self.manager.layout()

    def minimize(self) -> None:
        self.minimized = True
        self.manager.after_hide(self)

    # --- déplacement / redimensionnement ------------------------------------
    def _floating(self) -> bool:
        return not self.maximized and not self.manager.tiling.get(self.workspace, False)

    def _start_drag(self, event: tk.Event) -> None:
        self.manager.focus(self)
        if self._floating():
            self._drag = (event.x_root - self.winfo_x(), event.y_root - self.winfo_y())

    def _drag_move(self, event: tk.Event) -> None:
        if self._drag is None:
            return
        x, y, width, height = self.rect
        area_w, area_h = self.manager.size()
        x = min(max(event.x_root - self._drag[0], 80 - width), area_w - 80)
        y = min(max(event.y_root - self._drag[1], 0), area_h - 24)
        self.rect = (x, y, width, height)
        self.place(x=x, y=y, width=width, height=height)

    def _end_drag(self, _event: tk.Event) -> None:
        self._drag = None

    def _start_resize(self, event: tk.Event) -> None:
        self.manager.focus(self)
        if self._floating():
            self._resize = (event.x_root, event.y_root, self.rect[2], self.rect[3])

    def _resize_move(self, event: tk.Event) -> None:
        if self._resize is None:
            return
        start_x, start_y, width, height = self._resize
        x, y, _w, _h = self.rect
        area_w, area_h = self.manager.size()
        width = min(max(width + event.x_root - start_x, MIN_WIDTH), max(MIN_WIDTH, area_w - x))
        height = min(max(height + event.y_root - start_y, MIN_HEIGHT), max(MIN_HEIGHT, area_h - y))
        self.rect = (x, y, width, height)
        self.place(x=x, y=y, width=width, height=height)


class WindowManager:
    def __init__(self, area: tk.Frame, workspaces: int = 4, on_change: Callable[[], None] | None = None) -> None:
        self.area = area
        self.workspaces = workspaces
        self.on_change = on_change
        self.windows: list[WindowFrame] = []
        self.current = 1
        self.tiling: dict[int, bool] = {}
        self.focused: WindowFrame | None = None
        self._mru: list[WindowFrame] = []
        self._alive = True
        self._cascade = 0
        area.bind("<Configure>", lambda _e: self.layout())
        area.bind_all("<ButtonPress>", self._on_press, add="+")

    # --- infos --------------------------------------------------------------
    def size(self) -> tuple[int, int]:
        return max(1, self.area.winfo_width()), max(1, self.area.winfo_height())

    def changed(self) -> None:
        if self.on_change is not None:
            self.on_change()

    def in_workspace(self, workspace: int) -> list[WindowFrame]:
        return [item for item in self.windows if item.workspace == workspace]

    def visible(self) -> list[WindowFrame]:
        return [item for item in self.in_workspace(self.current) if not item.minimized]

    # --- création / destruction ---------------------------------------------
    def create(
        self, title: str, size: tuple[int, int] = (760, 480),
        workspace: int | None = None, maximize: bool = False,
    ) -> WindowFrame:
        workspace = workspace or self.current
        area_w, area_h = self.size()
        width = min(size[0], max(MIN_WIDTH, area_w - 40))
        height = min(size[1], max(MIN_HEIGHT, area_h - 40))
        offset = 28 * (self._cascade % 8)
        self._cascade += 1
        rect = (min(30 + offset, max(0, area_w - width)), min(24 + offset, max(0, area_h - height)), width, height)
        window = WindowFrame(self, title, rect, workspace)
        window.maximized = maximize
        self.windows.append(window)
        self.layout()
        if workspace == self.current:
            self.focus(window)
        self.changed()
        return window

    def destroy_window(self, window: WindowFrame) -> None:
        if window not in self.windows:
            return
        self.windows.remove(window)
        cleanup = getattr(window.content, "cleanup", None)
        if callable(cleanup):
            try:
                cleanup()
            except Exception:  # une appli qui plante à la fermeture ne bloque pas l'OS
                pass
        callback, window.on_closed = window.on_closed, None
        if self.focused is window:
            self.focused = None
        try:
            window.destroy()
        except tk.TclError:
            pass
        if callback is not None:
            callback()
        if window in self._mru:
            self._mru.remove(window)
        if self.focused is None:
            self.refocus()
        self.layout()
        self.changed()

    # --- focus / espaces ----------------------------------------------------
    def focus(self, window: WindowFrame, keyboard: bool = False) -> None:
        if window not in self.windows:
            return
        if window.workspace != self.current:
            self.switch(window.workspace)
        if window.minimized:
            window.minimized = False
            self.layout()
        previous = self.focused
        if window in self._mru:
            self._mru.remove(window)
        self._mru.append(window)
        self.focused = window
        if previous is not None and previous is not window and previous in self.windows:
            previous.set_focused(False)
        window.set_focused(True)
        window.lift()
        if keyboard:
            window.focus_body()
        self.changed()

    def refocus(self) -> None:
        """Donne le focus à la fenêtre visible utilisée le plus récemment ; sinon à personne.

        Sans fenêtre à focaliser, le clavier est ramené sur le bureau pour ne jamais
        rester sur un widget caché (sinon les frappes y partiraient à l'aveugle)."""
        visible = self.visible()
        for window in reversed(self._mru):
            if window in visible:
                self.focus(window, keyboard=True)
                return
        if visible:
            self.focus(visible[-1], keyboard=True)
            return
        self.area.focus_set()

    def shutdown(self) -> None:
        self._alive = False

    def _on_press(self, event: tk.Event) -> None:
        if not self._alive:
            return
        widget = event.widget
        while isinstance(widget, tk.Misc):
            if isinstance(widget, WindowFrame):
                if widget is not self.focused:
                    self.focus(widget)
                return
            widget = getattr(widget, "master", None)

    def switch(self, workspace: int) -> None:
        if not 1 <= workspace <= self.workspaces:
            return
        self.current = workspace
        self.layout()
        if self.focused is not None and self.focused.workspace != workspace:
            self.focused.set_focused(False)
            self.focused = None
        if self.focused is None:
            self.refocus()
        self.changed()

    def move_to(self, window: WindowFrame, workspace: int) -> None:
        if not 1 <= workspace <= self.workspaces:
            return
        window.workspace = workspace
        if self.focused is window and workspace != self.current:
            window.set_focused(False)
            self.focused = None
        self.layout()
        if self.focused is None:
            self.refocus()
        self.changed()

    def cycle(self, step: int = 1) -> None:
        visible = self.visible()
        if not visible:
            return
        if self.focused in visible:
            index = (visible.index(self.focused) + step) % len(visible)
        else:
            index = 0
        self.focus(visible[index], keyboard=True)

    def after_hide(self, window: WindowFrame) -> None:
        if self.focused is window:
            window.set_focused(False)
            self.focused = None
        self.layout()
        self.refocus()
        self.changed()

    def toggle_tiling(self, workspace: int | None = None) -> bool:
        workspace = workspace or self.current
        self.tiling[workspace] = not self.tiling.get(workspace, False)
        self.layout()
        self.changed()
        return self.tiling[workspace]

    # --- mise en page ---------------------------------------------------------
    def layout(self) -> None:
        width, height = self.size()
        shown = self.visible()
        for window in self.windows:
            if window not in shown:
                window.place_forget()
        if self.tiling.get(self.current, False):
            rects = tile_layout(len(shown), width, height)
            for window, rect in zip(shown, rects):
                window.place(x=rect[0], y=rect[1], width=rect[2], height=rect[3])
        else:
            for window in shown:
                if window.maximized:
                    window.place(x=0, y=0, width=width, height=height)
                else:
                    x, y, w, h = window.rect
                    window.place(x=x, y=y, width=min(w, width), height=min(h, height))
        for window in shown:
            if window is self.focused:
                window.lift()
