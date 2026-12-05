import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ai_engine import (AIMonitor, Baseline, assess, assess_all, is_public_address,
                       looks_random, safe_to_freeze)
from winsys import PersistenceEntry, ProcessInfo

WIN = {"SystemRoot": r"C:\Windows"}


def proc(pid, name, image="", command="", parent=1, created=10):
    return ProcessInfo(pid, parent, name, image, command, created)


class ScoringTests(unittest.TestCase):
    def run_assess(self, process, others=(), known=frozenset(), remote=()):
        by_pid = {p.pid: p for p in (process, *others)}
        with mock.patch.dict("os.environ", WIN):
            return assess(process, by_pid, set(known), remote)

    def test_normal_program_scores_zero(self):
        result = self.run_assess(proc(100, "notepad.exe", r"C:\Windows\System32\notepad.exe"))
        self.assertEqual(result.score, 0)
        self.assertEqual(result.level, "normal")

    def test_impostor_in_temp_is_suspect(self):
        result = self.run_assess(proc(
            100, "svchost.exe", r"C:\Users\a\AppData\Local\Temp\svchost.exe"))
        self.assertEqual(result.level, "suspect")
        self.assertTrue(any("IMPOSTEUR" in r for r in result.reasons))

    def test_document_launching_shell(self):
        word = proc(50, "winword.exe", r"C:\Program Files\Office\winword.exe", created=5)
        child = proc(100, "powershell.exe", r"C:\Windows\System32\powershell.exe",
                     "powershell -enc " + "A" * 30, parent=50, created=9)
        result = self.run_assess(child, [word])
        self.assertGreaterEqual(result.score, 60)

    def test_pid_reuse_does_not_trigger_parent_rule(self):
        word = proc(50, "winword.exe", "x", created=99)  # plus récent que l'enfant
        child = proc(100, "cmd.exe", r"C:\Windows\System32\cmd.exe", parent=50, created=9)
        self.assertEqual(self.run_assess(child, [word]).score, 0)

    def test_approved_program_is_lowered_and_unknown_flagged(self):
        image = r"C:\Users\a\Downloads\outil.exe"
        unknown = self.run_assess(proc(1, "outil.exe", image), known={r"c:\autre.exe"})
        approved = self.run_assess(proc(1, "outil.exe", image),
                                   known={os.path.normcase(image)})
        self.assertGreater(unknown.score, approved.score)

    def test_helpers(self):
        self.assertTrue(looks_random("x7k2qzpw9m"))
        self.assertTrue(looks_random("a1b2c3d4e5f6"))
        self.assertFalse(looks_random("chrome"))
        self.assertFalse(looks_random("notepadplus"))
        self.assertTrue(is_public_address("8.8.8.8:443"))
        self.assertFalse(is_public_address("192.168.1.5:80"))
        self.assertFalse(is_public_address("[::1]:80"))

    def test_assess_all_sorted_and_skips_kernel(self):
        rows = assess_all([proc(4, "System"), proc(7, "ok.exe", r"C:\Windows\ok.exe"),
                           proc(8, "svchost.exe", r"C:\Users\a\AppData\Local\Temp\svchost.exe")],
                          set())
        self.assertEqual([r[0].pid for r in rows], [8, 7])

    def test_safe_to_freeze_refuses_critical(self):
        self.assertFalse(safe_to_freeze(proc(500, "lsass.exe", r"C:\Windows\System32\lsass.exe")))
        self.assertFalse(safe_to_freeze(proc(500, "x.exe", "")))
        self.assertTrue(safe_to_freeze(proc(500, "x.exe", r"C:\Users\a\Downloads\x.exe")))


class FakeBackend:
    def __init__(self):
        self.items, self.entries = [proc(10, "a.exe", r"C:\Windows\a.exe")], []

    def processes(self):
        return list(self.items)

    def detailed_processes(self, pids=None):
        return [p for p in self.items if pids is None or p.pid in pids]

    def persistence(self, include_system=True):
        return list(self.entries), []


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.events, self.backend = [], FakeBackend()
        self.state = {"defender": True}
        self.monitor = AIMonitor(
            self.backend, self.events.append, baseline=Baseline(Path(self.temporary.name)),
            defender_ok=lambda: self.state["defender"], slow_every=1)

    def test_only_new_suspicious_process_is_reported_once(self):
        with mock.patch.dict("os.environ", WIN):
            self.monitor.prime()
            self.backend.items.append(
                proc(200, "svchost.exe", r"C:\Users\a\AppData\Local\Temp\svchost.exe", created=50))
            self.backend.items.append(proc(201, "ok.exe", r"C:\Windows\ok.exe", created=51))
            self.monitor.poll()
            self.monitor.poll()
        alerts = [e for e in self.events if e.kind == "alerte" and e.process]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].process.pid, 200)

    def test_new_startup_entry_and_defender_off(self):
        self.monitor.prime()
        self.backend.entries.append(PersistenceEntry(
            "registre", "Run", "x", r'"C:\Users\a\AppData\Local\Temp\x.exe"'))
        self.state["defender"] = False
        for _ in range(4):
            self.monitor.poll()
        messages = " ".join(e.message for e in self.events)
        self.assertIn("NOUVEAU DÉMARRAGE", messages)
        self.assertIn("DÉSACTIVÉ", messages)

    def test_appdata_startup_alone_is_not_flagged(self):
        self.monitor.prime()
        self.backend.entries.append(PersistenceEntry(
            "registre", "Run", "Discord", r'"C:\Users\a\AppData\Local\Discord\Update.exe" --start'))
        self.monitor.poll()
        self.assertEqual([e for e in self.events if e.entry is not None and e.score >= 70], [])

    def test_partial_startup_read_does_not_flood(self):
        self.backend.entries.append(PersistenceEntry("registre", "Run", "a", r"C:\Temp\a.exe"))
        self.monitor.prime()
        original = self.backend.persistence
        self.backend.persistence = lambda include_system=True: ([], ["Run : accès refusé"])
        self.monitor.poll()
        self.backend.persistence = original
        self.monitor.poll()
        self.assertFalse([e for e in self.events if e.entry is not None])

    def test_first_start_seeds_baseline(self):
        self.assertFalse(self.monitor.baseline.exists)
        self.monitor.prime()
        self.assertTrue(self.monitor.baseline.exists)

    def test_impostor_can_be_frozen_but_real_system_process_cannot(self):
        with mock.patch.dict("os.environ", WIN):
            self.assertTrue(safe_to_freeze(proc(500, "svchost.exe", r"C:\Users\a\Temp\svchost.exe")))
            with mock.patch("remediation.protection_reason", return_value="fichier Windows"):
                self.assertFalse(safe_to_freeze(
                    proc(500, "svchost.exe", r"C:\Windows\System32\svchost.exe")))

    def test_baseline_roundtrip(self):
        base = Baseline(Path(self.temporary.name))
        self.assertEqual(base.add([r"C:\X\a.exe", ""]), 1)
        self.assertEqual(base.add([r"C:\X\a.exe"]), 0)
        base.clear()
        self.assertEqual(base.load(), set())

    def test_thread_reports_stop(self):
        import time
        self.monitor.interval = 0.01
        self.monitor.start()
        time.sleep(0.1)
        self.monitor.stop()
        time.sleep(0.1)
        self.assertEqual(self.events[-1].kind, "arret")


if __name__ == "__main__":
    unittest.main()
