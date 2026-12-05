"""Garde-fous Tk pour héberger plusieurs applications dans une seule fenêtre racine.

Dans une appli autonome, détruire la racine arrête tout. Dans l'OS, la racine
vit toujours quand une fenêtre se ferme : les boucles `after()` de l'appli
fermée doivent donc s'arrêter d'elles-mêmes, sinon elles continueraient à
toucher des widgets détruits.
"""

from __future__ import annotations

import tkinter as tk

_original_after = tk.Misc.after
_original_cancel = tk.Misc.after_cancel
_installed = False


def install_after_guard() -> None:
    """Ignore les rappels `after()` dont le widget n'existe plus (idempotent)."""
    global _installed
    if _installed:
        return
    _installed = True

    def guarded_after(self: tk.Misc, ms, func=None, *args):  # type: ignore[no-untyped-def]
        if func is None:
            return _original_after(self, ms)

        def callback(*call_args):  # type: ignore[no-untyped-def]
            try:
                if not self.winfo_exists():
                    return None
            except tk.TclError:
                return None
            return func(*call_args)

        # Enregistré sur la racine : si `self` est détruit avant l'échéance, la commande Tcl
        # existe encore et le rappel s'éteint proprement (sinon : « invalid command name »).
        return _original_after(self._root(), ms, callback, *args)

    def guarded_cancel(self: tk.Misc, identifier) -> None:  # type: ignore[no-untyped-def]
        # Les commandes sont enregistrées sur la racine : on annule depuis la racine.
        _original_cancel(self._root(), identifier)

    tk.Misc.after = guarded_after  # type: ignore[method-assign]
    tk.Misc.after_cancel = guarded_cancel  # type: ignore[method-assign]
