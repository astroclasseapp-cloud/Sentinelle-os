"""Tests d'intégration graphique (ignorés sans Tk ni écran)."""

import os
import sys
import tempfile
import traceback
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import tkinter as tk
    _probe = tk.Tk()
    _probe.destroy()
    HAVE_TK = True
except Exception:  # pas de Tk ou pas d'écran
    HAVE_TK = False


def quiet_destroy(root):
    """Annule les rappels en attente avant de détruire la racine (évite le bruit entre tests)."""
    try:
        for identifier in root.tk.splitlist(root.tk.call("after", "info")):
            root.after_cancel(identifier)
        root.destroy()
    except tk.TclError:
        pass


@unittest.skipUnless(HAVE_TK, "Tk ou écran indisponible")
class DesktopTests(unittest.TestCase):
    def setUp(self):
        from sos.config import OsConfig
        from sos.desktop import Desktop
        from sos.kernel import Kernel

        self.errors = []
        self.root = tk.Tk()
        self.root.report_callback_exception = lambda *a: self.errors.append("".join(traceback.format_exception(*a)))
        self.root.geometry("1200x760+0+0")
        self.exits = []
        self.config = OsConfig(autostart_sentinelle=False, boot_animation=False)
        self.desktop = Desktop(self.root, Kernel(), self.config, self.exits.append)
        self.pump(5)

    def tearDown(self):
        quiet_destroy(self.root)
        self.assertEqual(self.errors, [])

    def pump(self, times=3):
        for _ in range(times):
            self.root.update()

    def test_every_security_app_opens_and_closes(self):
        ids = ("netscan", "integrity", "inspector", "eventlog", "passwords", "ctf", "codeaudit",
               "connections", "sysaudit", "deception")
        for app_id in ids:
            self.desktop.launch(app_id)
            self.pump(4)
            self.assertEqual(len(self.desktop.kernel.running(app_id)), 1, app_id)
        self.assertEqual(len(self.desktop.wm.windows), len(ids))
        for window in list(self.desktop.wm.windows):
            window.request_close()
            self.pump(2)
        self.assertEqual(self.desktop.kernel.running(), [])

    def test_codeaudit_and_passwords_work_in_ui(self):
        import time
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "bad.py").write_text("import pickle\npickle.loads(x)\neval(y)\n")
            self.desktop.launch("codeaudit")
            app = self.desktop.wm.focused.content
            app.path.set(folder)
            app.audit()
            deadline = time.time() + 5
            while app.busy and time.time() < deadline:
                self.pump(2)
                time.sleep(0.02)
            self.pump(8)
            self.assertIn("pickle", app.text_content().lower())
        self.desktop.launch("passwords")
        app = self.desktop.wm.focused.content
        app.box.insert("1.0", "123456\n123456")
        app.evaluate()
        self.assertIn("très faible", app.text_content())
        self.assertIn("réutilisé", app.text_content())

    def test_netscan_refuses_public_target(self):
        self.desktop.launch("netscan")
        app = self.desktop.wm.focused.content
        app.target.set("8.8.8.8")
        app.start()
        self.assertIn("Refusé", app.text_content())

    def test_decoys_need_consent_and_stop_cleanly(self):
        with tempfile.TemporaryDirectory() as data:
            with mock.patch.dict(os.environ, {"XDG_DATA_HOME": data, "LOCALAPPDATA": data}):
                self.desktop.launch("deception")
                app = self.desktop.wm.focused.content
                app.decoy_dir.set(str(Path(data, "appats")))
                app.start()
                self.assertIsNone(app.manager)  # pas de consentement : rien ne s'ouvre
                app.consent.set(True)
                app.auto_block.set(False)
                app.DEFAULT_PORTS = {"http": 0}
                app.start()
                self.assertIsNotNone(app.manager)
                self.assertTrue(Path(data, "appats").exists())
                app.stop()
                self.assertIsNone(app.manager)
                self.desktop.wm.focused.request_close()
                self.pump(3)

    def test_hide_to_tray_logic(self):
        self.assertFalse(self.desktop.can_hide())  # pas de zone de notification hors Windows

    def test_launch_and_close(self):
        self.desktop.launch("terminal")
        self.pump()
        kernel = self.desktop.kernel
        self.assertEqual(len(kernel.running("terminal")), 1)
        window = self.desktop.wm.focused
        self.assertEqual(window.title, "Terminal")
        window.request_close()
        self.pump()
        self.assertEqual(kernel.running(), [])
        self.assertEqual(self.desktop.wm.windows, [])

    def test_single_instance_refocuses(self):
        self.desktop.launch("monitor")
        self.desktop.launch("about")
        self.desktop.launch("monitor")
        self.pump()
        self.assertEqual(len(self.desktop.kernel.running("monitor")), 1)
        self.assertEqual(self.desktop.wm.focused.title, "Moniteur")

    def test_workspaces_and_send(self):
        wm = self.desktop.wm
        self.desktop.launch("terminal")
        first = wm.focused
        wm.switch(2)
        self.pump()
        self.assertFalse(first.winfo_ismapped())
        self.desktop.launch("files")
        second = wm.focused
        self.assertEqual(second.workspace, 2)
        self.desktop._send(1)
        self.pump()
        self.assertEqual(wm.current, 1)
        self.assertEqual(second.workspace, 1)
        self.assertEqual(self.desktop.kernel.get(self.desktop.kernel.running("files")[0].pid).workspace, 1)

    def test_tiling_fills_area_without_overlap(self):
        wm = self.desktop.wm
        for app in ("terminal", "terminal", "files"):
            self.desktop.launch(app)
        wm.toggle_tiling()
        self.pump(5)
        rects = [(w.winfo_x(), w.winfo_y(), w.winfo_width(), w.winfo_height()) for w in wm.visible()]
        self.assertEqual(len(rects), 3)
        for i, a in enumerate(rects):
            for b in rects[i + 1:]:
                self.assertTrue(a[0] + a[2] <= b[0] or b[0] + b[2] <= a[0]
                                or a[1] + a[3] <= b[1] or b[1] + b[3] <= a[1], (a, b))
        wm.toggle_tiling()
        self.pump()

    def test_minimize_and_restore_via_focus(self):
        wm = self.desktop.wm
        self.desktop.launch("terminal")
        window = wm.focused
        window.minimize()
        self.pump()
        self.assertFalse(window.winfo_ismapped())
        wm.focus(window)
        self.pump()
        self.assertTrue(window.winfo_ismapped())

    def test_cycle_focus(self):
        wm = self.desktop.wm
        self.desktop.launch("terminal")
        a = wm.focused
        self.desktop.launch("files")
        b = wm.focused
        wm.cycle(1)
        self.assertIs(wm.focused, a)
        wm.cycle(-1)
        self.assertIs(wm.focused, b)

    def test_terminal_typing_and_history(self):
        self.desktop.launch("terminal")
        terminal = self.desktop.wm.focused.content
        terminal.text.insert("end", "echo salut")
        terminal._enter(None)
        self.assertIn("salut", terminal.text.get("1.0", "end"))
        terminal._history(-1)
        self.assertEqual(terminal._line(), "echo salut")
        terminal._replace_line("")
        terminal.text.insert("end", "cl")
        terminal._tab(None)
        self.assertEqual(terminal._line(), "clear ")
        terminal._replace_line("clear")
        terminal._enter(None)
        self.assertEqual(terminal.text.get("1.0", "end-1c").count("echo salut"), 0)

    def test_terminal_cannot_erase_prompt(self):
        self.desktop.launch("terminal")
        terminal = self.desktop.wm.focused.content
        before = terminal.text.get("1.0", "end-1c")
        terminal.text.mark_set("insert", "input")
        self.assertEqual(terminal._backspace(None), "break")
        self.assertEqual(terminal.text.get("1.0", "end-1c"), before)

    def test_terminal_opens_apps_and_kill(self):
        self.desktop.launch("terminal")
        terminal = self.desktop.wm.focused.content
        terminal.text.insert("end", "open monitor")
        terminal._enter(None)
        self.pump()
        self.assertEqual(len(self.desktop.kernel.running("monitor")), 1)
        pid = self.desktop.kernel.running("monitor")[0].pid
        terminal._replace_line(f"kill {pid}")
        terminal._enter(None)
        self.pump()
        self.assertEqual(self.desktop.kernel.running("monitor"), [])

    def test_editor_dirty_close_asks(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "n.txt"
            path.write_text("abc", encoding="utf-8")
            self.desktop.launch("editor", path=str(path))
            window = self.desktop.wm.focused
            editor = window.content
            self.assertEqual(editor.text.get("1.0", "end-1c"), "abc")
            editor.text.insert("end", "def")
            self.pump()
            self.assertTrue(editor.dirty)
            with mock.patch("sos.apps.editor.messagebox.askyesnocancel", return_value=None):
                window.request_close()
                self.assertIn(window, self.desktop.wm.windows)
            with mock.patch("sos.apps.editor.messagebox.askyesnocancel", return_value=True):
                window.request_close()
            self.pump()
            self.assertEqual(path.read_text(encoding="utf-8"), "abcdef")
            self.assertEqual(self.desktop.wm.windows, [])

    def test_files_never_executes_and_navigates(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "sub").mkdir()
            Path(folder, "prog.exe").write_bytes(b"MZ\x00\x00")
            self.desktop.launch("files", path=folder)
            files = self.desktop.wm.focused.content
            names = [files.tree.item(i, "text") for i in files.tree.get_children()]
            self.assertEqual(names, ["sub/", "prog.exe"])
            files.tree.selection_set(files.tree.get_children()[1])
            files.open_selected()
            self.assertIn("pas exécuté", files.status.get())
            self.assertEqual(self.desktop.kernel.running("editor"), [])
            files.tree.selection_set(files.tree.get_children()[0])
            files.open_selected()
            self.assertEqual(files.cwd, Path(folder) / "sub")

    def test_launcher_runs_selection(self):
        self.desktop.show_launcher()
        self.pump()
        self.assertIsNotNone(self.desktop._launcher)
        entry = [w for w in self.desktop._launcher.winfo_children()[0].winfo_children() if isinstance(w, tk.Entry)][0]
        entry.insert(0, "termi")
        self.pump()
        entry.event_generate("<Return>")
        self.pump()
        self.assertIsNone(self.desktop._launcher)
        self.assertEqual(len(self.desktop.kernel.running("terminal")), 1)

    def test_lock_blocks_shortcuts_launch_and_double_lock(self):
        self.config.set_password("pw")
        self.desktop.launch("terminal")
        self.desktop.lock()
        self.pump()
        overlay = self.desktop._lock_overlay
        self.assertTrue(self.desktop.locked)
        self.root.event_generate("<Alt-q>")
        self.root.event_generate("<F1>")
        self.pump()
        self.assertEqual(len(self.desktop.wm.windows), 1)
        self.assertIsNone(self.desktop._launcher)
        self.desktop.launch("files")
        self.assertEqual(len(self.desktop.wm.windows), 1)
        self.desktop.lock()
        self.assertIs(self.desktop._lock_overlay, overlay)
        with mock.patch("sos.desktop.messagebox.askyesno", return_value=True):
            self.desktop.end_session("poweroff")
        self.pump(10)
        self.assertEqual(self.exits, [])
        screen = overlay.winfo_children()[0]
        screen.password.set("pw")
        screen.submit()
        self.pump()
        self.assertFalse(self.desktop.locked)

    def test_kill_terminal_from_itself(self):
        self.desktop.launch("terminal")
        terminal = self.desktop.wm.focused.content
        pid = self.desktop.kernel.running("terminal")[0].pid
        terminal.text.insert("end", f"kill {pid}")
        terminal._enter(None)
        self.pump()
        self.assertEqual(self.desktop.wm.windows, [])

    def test_monitor_kill_itself(self):
        self.desktop.launch("monitor")
        monitor = self.desktop.wm.focused.content
        monitor._fill_apps()
        monitor.apps.selection_set(monitor.apps.get_children()[0])
        monitor.kill_selected()
        self.pump()
        self.assertEqual(self.desktop.wm.windows, [])

    def test_focus_leaves_hidden_window(self):
        wm = self.desktop.wm
        self.desktop.launch("terminal")
        window = wm.focused
        window.minimize()
        self.pump()
        self.assertFalse(str(self.root.focus_get()).startswith(str(window)))
        self.desktop.launch("terminal")
        second = wm.focused
        wm.switch(3)
        self.pump()
        self.assertFalse(str(self.root.focus_get()).startswith(str(second)))

    def test_focus_returns_to_most_recent(self):
        wm = self.desktop.wm
        for app in ("terminal", "files", "about"):
            self.desktop.launch(app)
        windows = list(wm.windows)
        wm.focus(windows[0])
        wm.focus(windows[2])
        windows[2].close_now()
        self.pump()
        self.assertIs(wm.focused, windows[0])

    def test_end_session_cancelled_stays_cancelled(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "n.txt"
            path.write_text("abc", encoding="utf-8")
            self.desktop.launch("editor", path=str(path))
            editor = self.desktop.wm.focused.content
            editor.text.insert("end", "x")
            self.pump()
            with mock.patch("sos.desktop.messagebox.askyesno", return_value=True), \
                    mock.patch("sos.apps.editor.messagebox.askyesnocancel", return_value=None):
                self.desktop.end_session("poweroff")
            for _ in range(14):
                self.pump()
                __import__("time").sleep(0.3)
            editor.text.edit_modified(False)
            self.desktop.wm.focused.close_now()
            for _ in range(5):
                self.pump()
            self.assertEqual(self.exits, [])

    def test_editor_preserves_crlf_and_ansi(self):
        with tempfile.TemporaryDirectory() as folder:
            crlf = Path(folder) / "a.txt"
            crlf.write_bytes(b"un\r\ndeux\r\n")
            ansi = Path(folder) / "b.txt"
            ansi.write_bytes("caf\xe9".encode("cp1252"))
            self.desktop.launch("editor", path=str(crlf))
            editor = self.desktop.wm.focused.content
            editor.text.insert("end", "trois")
            editor.save()
            self.assertEqual(crlf.read_bytes(), b"un\r\ndeux\r\ntrois")
            self.assertTrue(editor.load(ansi))
            self.assertEqual(editor.text.get("1.0", "end-1c"), "café")
            editor.text.insert("end", "!")
            editor.save()
            self.assertEqual(ansi.read_bytes(), "café!".encode("cp1252"))

    def test_terminal_selection_cannot_delete_history(self):
        self.desktop.launch("terminal")
        terminal = self.desktop.wm.focused.content
        terminal.text.tag_add("sel", "1.0", "end-1c")
        before = terminal.text.get("1.0", "end-1c")
        self.assertEqual(terminal._guard_edit(None), "break")
        terminal.text.tag_add("sel", "1.0", "end-1c")
        terminal._key(None)
        self.assertEqual(terminal.text.tag_ranges("sel"), ())
        self.assertEqual(terminal.text.get("1.0", "end-1c"), before)

    def test_lock_without_password_only_notifies(self):
        self.desktop.lock()
        self.assertEqual(len(self.root.winfo_children()), 1)

    def test_lock_with_password(self):
        self.config.set_password("pw")
        self.desktop.lock()
        self.pump()
        overlay = [w for w in self.root.winfo_children() if w is not self.desktop.frame][-1]
        screen = overlay.winfo_children()[0]
        screen.password.set("mauvais")
        screen.submit()
        self.assertEqual(screen.message.get(), "Login incorrect")
        screen._blocked_until = 0
        screen.password.set("pw")
        screen.submit()
        self.pump()
        self.assertFalse(overlay.winfo_exists())

    def test_end_session_closes_apps(self):
        self.desktop.launch("terminal")
        self.desktop.launch("files")
        with mock.patch("sos.desktop.messagebox.askyesno", return_value=True):
            self.desktop.end_session("logout")
        for _ in range(10):
            self.pump()
        self.assertEqual(self.exits, ["logout"])

    def test_end_session_declined(self):
        self.desktop.launch("terminal")
        with mock.patch("sos.desktop.messagebox.askyesno", return_value=False):
            self.desktop.end_session("poweroff")
        self.assertEqual(self.exits, [])
        self.assertEqual(len(self.desktop.wm.windows), 1)

    def test_after_guard_stops_callbacks_of_destroyed_widgets(self):
        calls = []
        frame = tk.Frame(self.root)
        frame.after(30, lambda: calls.append(1))
        frame.destroy()
        self.root.after(120, lambda: None)
        end = __import__("time").time() + 0.3
        while __import__("time").time() < end:
            self.root.update()
        self.assertEqual(calls, [])


@unittest.skipUnless(HAVE_TK, "Tk ou écran indisponible")
class SentinelleEmbeddedTests(unittest.TestCase):
    def test_embedded_lifecycle_and_kill(self):
        from sos.config import OsConfig
        from sos.desktop import Desktop
        from sos.kernel import Kernel

        errors = []
        root = tk.Tk()
        root.report_callback_exception = lambda *a: errors.append("".join(traceback.format_exception(*a)))
        root.geometry("1280x800+0+0")
        with tempfile.TemporaryDirectory() as data:
            with mock.patch.dict(os.environ, {"XDG_DATA_HOME": data, "LOCALAPPDATA": data}):
                desktop = Desktop(root, Kernel(), OsConfig(autostart_sentinelle=False), lambda _a: None)
                try:
                    desktop.launch("sentinelle")
                    host = desktop.wm.focused.content
                    deadline = __import__("time").time() + 8
                    while not host.app.tabs and __import__("time").time() < deadline:
                        root.update()
                    self.assertTrue(host.app.tabs)  # tableau de bord construit
                    self.assertIsNone(host.app.splash)
                    desktop.launch("sentinelle", target=data)  # relance : même instance
                    self.assertEqual(len(desktop.kernel.running("sentinelle")), 1)
                    root.update()
                    notebook = host.app.notebook
                    notebook.select(0)
                    root.update()
                    self.assertTrue(host._owns(root.focus_get()))  # le focus est dans Sentinelle
                    root.event_generate("<Control-Key-3>")  # Tk l'envoie au widget qui a le focus
                    root.update()
                    self.assertEqual(notebook.index(notebook.select()), 2)
                    resumed = []
                    host.app._resume_frozen = lambda: resumed.append(1)
                    stopped = []
                    host.app.autopilot.stop = lambda: stopped.append(1)
                    pid = desktop.kernel.running("sentinelle")[0].pid
                    desktop.kernel.kill(pid)  # tué : le nettoyage doit quand même couper les threads
                    for _ in range(10):
                        root.update()
                    self.assertEqual(stopped, [1])
                    self.assertEqual(resumed, [1])  # tuée : les programmes figés sont relâchés
                    self.assertEqual(desktop.wm.windows, [])
                    end = __import__("time").time() + 0.6
                    while __import__("time").time() < end:
                        root.update()  # les anciennes boucles after() doivent s'éteindre sans erreur
                finally:
                    quiet_destroy(root)
        self.assertEqual(errors, [])


@unittest.skipUnless(HAVE_TK, "Tk ou écran indisponible")
class SessionTests(unittest.TestCase):
    def pump_until(self, root, condition, seconds=6):
        import time
        end = time.time() + seconds
        while time.time() < end and not condition():
            root.update()
        return condition()

    def test_boot_login_desktop_logout_reboot_poweroff(self):
        from sos.config import OsConfig
        from sos.session import Session

        errors = []
        root = tk.Tk()
        root.report_callback_exception = lambda *a: errors.append("".join(traceback.format_exception(*a)))
        config = OsConfig(autostart_sentinelle=False, boot_animation=True)
        config.set_password("pw")
        session = Session(root, config, windowed=True, speed=0.05)
        session.start()
        self.assertTrue(self.pump_until(root, lambda: type(session.screen).__name__ == "LoginScreen"))
        screen = session.screen
        screen.password.set("faux")
        screen.submit()
        self.assertIsNone(session.desktop)
        screen._blocked_until = 0
        screen.password.set("pw")
        screen.submit()
        self.assertIsNotNone(session.desktop)
        session.desktop.launch("terminal")
        with mock.patch("sos.desktop.messagebox.askyesno", return_value=True):
            session.desktop.end_session("logout")
        self.assertTrue(self.pump_until(root, lambda: session.desktop is None))
        self.assertEqual(type(session.screen).__name__, "LoginScreen")
        # second ouverture : un seul jeu de rappels d'horloge doit survivre
        session.screen.password.set("pw")
        session.screen.submit()
        self.assertIsNotNone(session.desktop)
        with mock.patch("sos.desktop.messagebox.askyesno", return_value=True):
            session.desktop.end_session("reboot")
        self.assertTrue(self.pump_until(root, lambda: type(session.screen).__name__ in ("BootScreen", "LoginScreen")))
        self.assertTrue(self.pump_until(root, lambda: type(session.screen).__name__ == "LoginScreen"))
        session.screen.password.set("pw")
        session.screen.submit()
        session.close_requested()
        self.assertTrue(self.pump_until(root, lambda: not _alive(root)))
        self.assertEqual(errors, [])


def _alive(root):
    try:
        return bool(root.winfo_exists())
    except tk.TclError:
        return False


if __name__ == "__main__":
    unittest.main()
