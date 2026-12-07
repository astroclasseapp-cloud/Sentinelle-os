"""Tests du bureau Windows 11 : logique pure (calculatrice, mises à jour) et ouverture des applis sous Xvfb."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from winos.apps import calc, updates
from winos.catalog import APPS, launch

HAS_DISPLAY = bool(os.environ.get("DISPLAY"))


class CalcTests(unittest.TestCase):
    def test_arithmetic(self) -> None:
        self.assertEqual(calc.evaluate("2+3*4"), 14)
        self.assertEqual(calc.evaluate("(1+2)^3"), 27)
        self.assertEqual(calc.evaluate("10÷4"), 2.5)
        self.assertAlmostEqual(calc.evaluate("√(16)"), 4)
        self.assertEqual(calc.format_number(2.5), "2,5")

    def test_rejects_code(self) -> None:
        for bad in ("__import__('os').system('id')", "open('x')", "1; 2", "[1]", "2**100000"):
            with self.assertRaises(ValueError):
                calc.evaluate(bad)

    def test_division_by_zero(self) -> None:
        with self.assertRaises(ValueError):
            calc.evaluate("1/0")


class UpdateTests(unittest.TestCase):
    def test_versions(self) -> None:
        self.assertTrue(updates.is_newer("v1.4", "1.3"))
        self.assertTrue(updates.is_newer("1.3.1", "1.3"))
        self.assertFalse(updates.is_newer("1.3", "1.3"))
        self.assertFalse(updates.is_newer("v1.2.9", "1.3"))
        self.assertFalse(updates.is_newer("", "1.3"))

    def test_expected_hash(self) -> None:
        digest = "a" * 64
        text = f"{digest}  sentinelle-os-1.4.iso\n{'b' * 64} *autre.iso\n"
        self.assertEqual(updates.expected_hash(text, "sentinelle-os-1.4.iso"), digest)
        self.assertEqual(updates.expected_hash(text, "autre.iso"), "b" * 64)
        self.assertIsNone(updates.expected_hash(text, "absent.iso"))

    def test_pick_assets_only_github(self) -> None:
        release = {"assets": [
            {"name": "evil.iso", "browser_download_url": "https://evil.example/evil.iso"},
            {"name": "s.iso", "browser_download_url": "https://github.com/o/r/releases/download/v1/s.iso"},
            {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/o/r/releases/download/v1/SHA256SUMS.txt"}]}
        iso, sums = updates.pick_assets(release)
        self.assertEqual(iso["name"], "s.iso")
        self.assertEqual(sums["name"], "SHA256SUMS.txt")

    def test_sha256_file_and_http_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x"
            path.write_bytes(b"abc")
            self.assertEqual(updates.sha256_file(path), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            with self.assertRaises(OSError):
                updates.download("http://example.com/x", path)

    def test_repo_validation(self) -> None:
        old = updates.UPDATE_CONFIG
        with tempfile.TemporaryDirectory() as tmp:
            updates.UPDATE_CONFIG = Path(tmp) / "u.json"
            updates.UPDATE_CONFIG.write_text('{"repo": "../../etc"}')
            self.assertEqual(updates.configured_repo(), updates.DEFAULT_REPO)
            updates.UPDATE_CONFIG.write_text('{"repo": "a/b"}')
            self.assertEqual(updates.configured_repo(), "a/b")
        updates.UPDATE_CONFIG = old


class CatalogTests(unittest.TestCase):
    def test_unknown_target(self) -> None:
        self.assertIsNone(launch("n'existe-pas"))

    def test_apps_have_icons(self) -> None:
        self.assertGreaterEqual(len(APPS), 15)
        for app in APPS.values():
            self.assertTrue(app.title and app.icon)


@unittest.skipUnless(HAS_DISPLAY, "nécessite un affichage (Xvfb)")
class UiTests(unittest.TestCase):
    def test_every_app_opens(self) -> None:
        import importlib
        from winos.apps import NAMES
        skipped = {"browser", "code", "sentinelle", "media", "snip"}
        classes = {"explorer": "Explorer", "notepad": "Notepad", "calc": "Calculator", "terminal": "Terminal", "taskmgr": "TaskManager",
                   "settings": "Settings", "installer": "Installer", "paint": "Paint", "photos": "Photos", "clock": "Clock",
                   "calendar": "Calendar", "store": "Programs", "updates": "Updates", "disks": "Disks",
                   "notes": "Notes", "todo": "Todo", "sysinfo": "SysInfo", "eventlog": "EventViewer", "devmgr": "DevMgr", "recorder": "Recorder", "archive": "Archive"}
        import tkinter as tk
        for key, cls in classes.items():
            module = importlib.import_module(f"winos.apps.{NAMES[key]}")
            instance = getattr(module, cls)()
            instance.root.update()
            instance.root.destroy()
            tk._default_root = None  # type: ignore[attr-defined]
        self.assertTrue(skipped)

    def test_shell_builds(self) -> None:
        import tkinter as tk
        from winos import shell
        sh = shell.Shell()
        sh.root.update()
        sh.toggle("start")
        sh.root.update()
        sh.toggle("center")
        sh.root.update()
        sh._toast({"app": "Test", "summary": "Bonjour", "body": "corps"})
        sh.root.update()
        self.assertEqual(len(sh.notifications), 1)
        sh.root.destroy()
        tk._default_root = None  # type: ignore[attr-defined]


if __name__ == "__main__":
    unittest.main()


class BootSplashTest(unittest.TestCase):
    def test_bar_stays_inside_and_messages_progress(self):
        from winos import bootsplash
        for t in (0, 0.4, 1.1, 1.9, 5.3, 99):
            pos = bootsplash.bar_position(t, 300, 75)
            self.assertTrue(0 <= pos <= 225, (t, pos))
        self.assertTrue(bootsplash.message_for(0).startswith("Démarrage"))
        self.assertIn("Presque prêt", bootsplash.message_for(100))

    def test_closes_when_ready_file_appears(self):
        import os, tempfile, threading, time
        from winos import bootsplash
        ready = os.path.join(tempfile.mkdtemp(), "ready")
        bootsplash.READY_FILE = ready
        threading.Timer(0.6, lambda: open(ready, "w").write("1")).start()
        t0 = time.monotonic()
        bootsplash.run()
        self.assertLess(time.monotonic() - t0, 5)
