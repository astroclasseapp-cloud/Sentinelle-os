"""Démon de notifications freedesktop (org.freedesktop.Notifications) : reçoit les notifications des
applications Linux, de Wine (via libnotify/D-Bus) et de VSCodium, puis les passe au shell.

Utilise `dbus-next`-free : on s'appuie sur `gdbus` via un petit serveur Python avec `dbus` (python3-dbus + GLib).
Si les modules D-Bus sont absents, un repli par FIFO (`/run/sentinelle-notify`) accepte aussi des
notifications JSON, ce qui permet au système (et aux scripts) de notifier sans D-Bus.
"""

from __future__ import annotations

import json
import os
import threading
from typing import Callable

FIFO = os.environ.get("SENTINELLE_NOTIFY_FIFO", "/run/sentinelle-notify")


def _fifo_loop(callback: Callable[[dict], None]) -> None:
    try:
        if not os.path.exists(FIFO):
            os.mkfifo(FIFO, 0o666)
    except OSError:
        return
    while True:
        try:
            with open(FIFO, "r", encoding="utf-8") as handle:
                for line in handle:
                    try:
                        note = json.loads(line)
                    except ValueError:
                        note = {"app": "Système", "summary": line.strip(), "body": ""}
                    if isinstance(note, dict):
                        callback(note)
        except OSError:
            return


def _dbus_loop(callback: Callable[[dict], None]) -> bool:
    try:
        import dbus
        import dbus.service
        from dbus.mainloop.glib import DBusGMainLoop
        from gi.repository import GLib
    except ImportError:
        return False

    DBusGMainLoop(set_as_default=True)

    class Server(dbus.service.Object):
        counter = 0

        @dbus.service.method("org.freedesktop.Notifications", in_signature="susssasa{sv}i", out_signature="u")
        def Notify(self, app, replaces, icon, summary, body, actions, hints, timeout):  # noqa: N802
            Server.counter += 1
            callback({"app": str(app), "summary": str(summary), "body": str(body), "timeout": int(timeout) if timeout > 0 else 5000})
            return Server.counter

        @dbus.service.method("org.freedesktop.Notifications", in_signature="", out_signature="as")
        def GetCapabilities(self):  # noqa: N802
            return ["body", "persistence"]

        @dbus.service.method("org.freedesktop.Notifications", in_signature="u", out_signature="")
        def CloseNotification(self, ident):  # noqa: N802
            return None

        @dbus.service.method("org.freedesktop.Notifications", in_signature="", out_signature="ssss")
        def GetServerInformation(self):  # noqa: N802
            return ("Sentinelle", "Sentinelle OS", "1.3", "1.2")

    try:
        bus = dbus.SessionBus()
        name = dbus.service.BusName("org.freedesktop.Notifications", bus)
        Server(bus, "/org/freedesktop/Notifications")
        _ = name
    except Exception:  # noqa: BLE001 - pas de bus de session : repli FIFO
        return False
    GLib.MainLoop().run()
    return True


def start(callback: Callable[[dict], None]) -> threading.Thread:
    def work() -> None:
        threading.Thread(target=_fifo_loop, args=(callback,), daemon=True).start()
        _dbus_loop(callback)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    return thread
