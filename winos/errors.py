"""Fenêtres d'erreur façon Windows + journal des erreurs + gestionnaire global d'exceptions.

- `show_error(titre, message, détails)` : boîte « Erreur » avec « Afficher les détails », « Copier », « Fermer ».
- `install_excepthook(nom_app)` : toute exception non gérée d'une appli ouvre cette boîte au lieu de disparaître en silence.
- `log_error(...)` : écrit dans ~/.local/state/sentinelle/errors.log (rotation à 500 Ko).
"""

from __future__ import annotations

import os
import sys
import time
import traceback
import tkinter as tk
from pathlib import Path

LOG_DIR = Path(os.environ.get("SENTINELLE_STATE", Path.home() / ".local" / "state" / "sentinelle"))
LOG_FILE = LOG_DIR / "errors.log"
MAX_LOG = 500_000


def log_error(app: str, text: str) -> None:
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > MAX_LOG:
            LOG_FILE.replace(LOG_FILE.with_suffix(".log.1"))
        with LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {app}\n{text}\n\n")
    except OSError:
        pass


def notify_system(summary: str, body: str) -> None:
    """Envoie aussi l'erreur au centre de notifications (si le shell tourne)."""
    import json
    fifo = os.environ.get("SENTINELLE_NOTIFY_FIFO", "/run/sentinelle-notify")
    try:
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
    except OSError:
        return
    try:
        os.write(fd, (json.dumps({"app": "Système", "summary": summary, "body": body[:200]}) + "\n").encode("utf-8"))
    except OSError:
        pass
    finally:
        os.close(fd)


def show_error(title: str, message: str, details: str = "", parent: tk.Misc | None = None) -> None:
    """Boîte d'erreur modale. Fonctionne même si aucune fenêtre Tk n'existe encore."""
    from .style import Theme, init_app
    own_root = parent is None and tk._default_root is None  # type: ignore[attr-defined]
    root = tk.Tk() if own_root else (parent or tk._default_root)  # type: ignore[attr-defined]
    if own_root:
        root.withdraw()
    theme = init_app(root) if own_root else Theme.current()
    c = theme.colors
    win = tk.Toplevel(root)
    win.title(title)
    win.configure(background=c["surface"])
    win.resizable(False, False)
    try:
        win.attributes("-topmost", True)
    except tk.TclError:
        pass
    top = tk.Frame(win, bg=c["surface"])
    top.pack(fill="x", padx=22, pady=(22, 10))
    badge = tk.Canvas(top, width=44, height=44, bg=c["surface"], highlightthickness=0)
    badge.pack(side="left")
    badge.create_oval(2, 2, 42, 42, fill=c["danger"], outline="")
    badge.create_text(22, 22, text="✕", fill="#ffffff", font=("TkDefaultFont", 18, "bold"))
    tk.Label(top, text=message, bg=c["surface"], fg=c["text"], wraplength=360, justify="left", font=theme.fonts.get("body")).pack(side="left", padx=14)
    box = tk.Text(win, height=9, width=60, bg=c["input"], fg=c["sub"], relief="flat", font=theme.fonts.get("mono"))
    box.insert("1.0", details)
    box.configure(state="disabled")

    def toggle() -> None:
        if box.winfo_ismapped():
            box.pack_forget()
            more.configure(text="Afficher les détails ▾")
        else:
            box.pack(padx=22, pady=(0, 8), before=buttons)
            more.configure(text="Masquer les détails ▴")

    def copy() -> None:
        win.clipboard_clear()
        win.clipboard_append(f"{title}\n{message}\n{details}")

    buttons = tk.Frame(win, bg=c["surface2"])
    buttons.pack(fill="x", side="bottom")
    more = tk.Button(buttons, text="Afficher les détails ▾", command=toggle, relief="flat", bg=c["surface2"], fg=c["text"], state="normal" if details else "disabled")
    more.pack(side="left", padx=10, pady=10)
    tk.Button(buttons, text="Copier", command=copy, relief="flat", bg=c["surface2"], fg=c["text"]).pack(side="left")
    tk.Button(buttons, text="Fermer", command=win.destroy, relief="flat", bg=theme.accent, fg="#ffffff", padx=18).pack(side="right", padx=10, pady=10)
    win.bind("<Escape>", lambda _e: win.destroy())
    win.update_idletasks()
    x = (win.winfo_screenwidth() - win.winfo_reqwidth()) // 2
    y = (win.winfo_screenheight() - win.winfo_reqheight()) // 3
    win.geometry(f"+{x}+{y}")
    win.grab_set()
    win.focus_force()
    root.wait_window(win)
    if own_root:
        root.destroy()


def install_excepthook(app_name: str) -> None:
    """Remplace sys.excepthook et le rapport d'erreurs de Tk callbacks."""
    def hook(exc_type, exc, tb) -> None:
        if issubclass(exc_type, KeyboardInterrupt):
            return
        text = "".join(traceback.format_exception(exc_type, exc, tb))
        log_error(app_name, text)
        try:
            show_error(f"{app_name} — erreur", f"{app_name} a rencontré un problème et doit se fermer.\n{exc_type.__name__}: {exc}", text)
        except tk.TclError:
            print(text, file=sys.stderr)

    sys.excepthook = hook

    def tk_hook(self, exc_type, exc, tb) -> None:  # noqa: ANN001 - signature imposée par Tk
        hook(exc_type, exc, tb)

    tk.Tk.report_callback_exception = tk_hook  # type: ignore[method-assign]
