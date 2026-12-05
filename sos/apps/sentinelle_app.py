"""Sentinelle (l'antivirus) hébergé dans une fenêtre de l'OS.

`SentinelleApp` attend une fenêtre racine Tk. Ici la « racine » est ce cadre,
qui fournit les quelques méthodes de fenêtre (titre, taille, protocole de
fermeture…) en les adaptant à la fenêtre de l'OS.
"""

from __future__ import annotations

import tkinter as tk
from typing import Any, Callable

from ..context import AppContext
from ..theme import BG


class SentinelleHost(tk.Frame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, bg=BG)
        self.ctx = ctx
        self._close_handler: Callable[[], None] | None = None
        self._finalizing = False
        self._closed = False
        from app import SentinelleApp  # import tardif : charge tout le moteur à la demande

        self.app = SentinelleApp(self, initial_target=ctx.extra.get("target"), embedded=True)
        # L'IA décide seule ; quand elle agit ou ne peut pas trancher, elle prévient
        # (toast dans l'OS et bulle de la zone de notification).
        self.app.notifier = ctx.desktop.background_notify
        ctx.set_title("Sentinelle — protection locale")

    # --- API fenêtre de l'OS ---------------------------------------------------
    def focus_main(self) -> None:
        self.focus_set()

    def handle_request(self, extra: dict[str, Any]) -> None:
        target = extra.get("target")
        if target:
            from pathlib import Path

            self.app._start_scan((Path(target),), "Analyse depuis l'OS")

    def request_close(self) -> bool:
        if self._close_handler is None:
            return False
        self._close_handler()
        return True

    def cleanup(self) -> None:
        """Appelé quand la fenêtre disparaît (même tuée) : coupe les threads de protection.

        Si Sentinelle est arrêtée sans passer par sa propre fermeture (kill, Moniteur),
        personne ne pourrait relâcher les programmes figés : on les reprend d'abord.
        """
        self._closed = True
        if not self.app._close_confirmed:
            try:
                self.app._resume_frozen()
            except Exception:
                pass
        self.app._stop_background()

    def _owns(self, widget: Any) -> bool:
        while isinstance(widget, tk.Misc):
            if widget is self:
                return True
            widget = getattr(widget, "master", None)
        return False

    def bind(self, sequence: str | None = None, func: Any = None, add: Any = None) -> Any:
        """Un Frame n'est pas dans les bindtags de ses enfants : les raccourcis de
        l'appli (Ctrl+1…9, F11…) passent par bind_all, filtrés sur cette fenêtre."""
        if sequence is None or func is None or not str(sequence).startswith("<"):
            return super().bind(sequence, func, add)

        def guarded(event: tk.Event) -> Any:
            if not self._closed and self._owns(event.widget):
                return func(event)
            return None

        return self.bind_all(sequence, guarded, add="+")

    # --- méthodes de fenêtre Tk simulées ----------------------------------------
    def title(self, *_args: Any, **_kwargs: Any) -> str:
        return ""

    def geometry(self, *_args: Any, **_kwargs: Any) -> str:
        return ""

    def minsize(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def withdraw(self) -> None:
        return None

    def deiconify(self) -> None:
        return None

    def attributes(self, *_args: Any, **_kwargs: Any) -> bool:
        return False

    def protocol(self, name: str | None = None, func: Callable[[], None] | None = None) -> Any:
        if name == "WM_DELETE_WINDOW" and func is not None:
            self._close_handler = func
        return None

    def destroy(self) -> None:
        # SentinelleApp._close_app appelle root.destroy() : on ferme la fenêtre de l'OS,
        # qui détruit à son tour ce cadre (second appel, avec _finalizing).
        if self._finalizing:
            super().destroy()
            return
        self._finalizing = True
        self.ctx.close()
        try:
            if self.winfo_exists():
                super().destroy()
        except tk.TclError:
            pass
