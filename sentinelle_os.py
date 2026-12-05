"""Point d'entrée de Sentinelle OS (bureau de type Arch/i3 sur Windows)."""

from __future__ import annotations

import argparse
import sys
import tkinter as tk


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentinelle OS — bureau logiciel")
    parser.add_argument("--windowed", action="store_true", help="fenêtre normale au lieu du plein écran")
    parser.add_argument("--fast", action="store_true", help="démarrage accéléré")
    parser.add_argument("--background", action="store_true", help="démarre caché (zone de notification)")
    parser.add_argument("--no-autostart", action="store_true", help="ne pas lancer Sentinelle à l'ouverture")
    arguments = parser.parse_args()
    from sos.session import Session

    root = tk.Tk()
    session = Session(
        root, windowed=arguments.windowed, speed=0.25 if arguments.fast else 1.0,
        autostart=False if arguments.no_autostart else None, background=arguments.background,
    )
    session.start()
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
