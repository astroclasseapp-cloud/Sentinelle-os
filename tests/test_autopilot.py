import tempfile
import unittest
from pathlib import Path

import policy
from ai_engine import AIEvent
from autopilot import Autopilot, load_mode, save_mode
from scanner import Finding
from trust import SignatureTrust
from winsys import PersistenceEntry, ProcessInfo


class FakeExecutor:
    def __init__(self, fail=()):
        self.calls, self.fail, self.frozen = [], set(fail), []

    def _do(self, name, *args):
        if name in self.fail:
            raise OSError("refusé")
        self.calls.append((name, *args))
        return "ok"

    def freeze(self, p): return self._do("freeze", p.pid)
    def block_network(self, path): return self._do("block", path)
    def neutralize(self, path, sha): return self._do("neutralize", path)
    def disable_startup(self, entry): return self._do("startup", entry.name)
    def enable_defender(self): return self._do("defender")
    def panic(self): return self._do("panic")
    def release(self, path): return 0
    def undo_all(self): return "annulé"


def pilot(mode="équilibré", fail=(), signed=False, **options):
    reports = []
    class Trust:
        def is_signed(self, path):
            return signed

    trust = Trust()
    executor = FakeExecutor(fail)
    autopilot = Autopilot(executor, reports.append, mode=mode, trust=trust, **options)
    return autopilot, executor, reports


TEMP = r"C:\Users\a\AppData\Local\Temp\evil.exe"


def bad_process(pid=9):
    return ProcessInfo(pid, 1, "evil.exe", TEMP, created=5)


def ai_event(score=75, process=None):
    return AIEvent("alerte", "suspect", score, process or bad_process(), reasons=("a", "b"))


class PolicyTests(unittest.TestCase):
    def test_modes_for_suspicious_process(self):
        process = bad_process()
        kinds = lambda mode, score: [a.kind for a in policy.plan_process(mode, process, score, ("x",), False)]
        self.assertEqual(kinds("observation", 99), [])
        self.assertEqual(kinds("prudent", 70), [])
        self.assertEqual(kinds("prudent", 85), ["freeze"])
        self.assertEqual(kinds("équilibré", 70), ["freeze"])
        self.assertEqual(kinds("équilibré", 90), ["freeze", "block_network"])
        self.assertEqual(kinds("offensif", 85), ["freeze", "block_network", "neutralize"])

    def test_signed_or_installed_is_never_touched(self):
        process = bad_process()
        self.assertEqual(policy.plan_process("offensif", process, 99, (), True), [])
        installed = ProcessInfo(9, 1, "tool.exe", r"C:\Program Files\Tool\tool.exe", created=5)
        self.assertEqual(policy.plan_process("offensif", installed, 99, (), False), [])

    def test_findings_only_certainties_act_by_default(self):
        certain = Finding("/x/a.com", "Signature locale", "Critique", "r", "h")
        heuristic = Finding(r"C:\Users\a\Downloads\b.exe", "Heuristique", "Élevée", "r", "h")
        self.assertEqual([a.target for a in policy.plan_findings("équilibré", [certain, heuristic])],
                         ["/x/a.com"])
        self.assertEqual(len(policy.plan_findings("offensif", [certain, heuristic])), 2)
        self.assertEqual(policy.plan_findings("observation", [certain]), [])


class AutopilotTests(unittest.TestCase):
    def test_suspect_process_is_frozen_once(self):
        autopilot, executor, reports = pilot()
        autopilot.handle("ai", ai_event())
        autopilot.handle("ai", ai_event())
        self.assertEqual(executor.calls, [("freeze", 9)])
        self.assertTrue(any(r.kind == "action" for r in reports))

    def test_signed_process_is_ignored(self):
        autopilot, executor, reports = pilot(signed=True)
        autopilot.handle("ai", ai_event())
        self.assertEqual(executor.calls, [])
        self.assertTrue(any(r.action == "ignoré" for r in reports))

    def test_failure_is_reported_not_raised(self):
        autopilot, executor, reports = pilot(fail=("freeze",))
        autopilot.handle("ai", ai_event())
        self.assertEqual(autopilot.stats["refus"], 1)
        self.assertTrue(any(r.kind == "refus" for r in reports))

    def test_action_storm_pauses_autopilot(self):
        autopilot, executor, reports = pilot(max_actions=3)
        for pid in range(10, 20):
            autopilot.handle("ai", ai_event(process=ProcessInfo(pid, 1, "e.exe", TEMP + str(pid), created=5)))
        self.assertTrue(autopilot.paused)
        self.assertLessEqual(len(executor.calls), 3)
        self.assertTrue(any("SÉCURITÉ" in r.action for r in reports))

    def test_new_startup_defender_and_canary(self):
        autopilot, executor, _ = pilot()
        entry = PersistenceEntry("registre", "Run", "mal", TEMP)
        autopilot.handle("ai", AIEvent("alerte", "démarrage", 70, entry=entry))
        autopilot.handle("ai", AIEvent("alerte", "Microsoft Defender vient d'être DÉSACTIVÉ", 90))
        autopilot.handle("canary", "RANÇONGICIEL POSSIBLE — x")
        self.assertEqual([c[0] for c in executor.calls], ["startup", "defender", "panic"])

    def test_same_program_new_pid_is_frozen_again(self):
        autopilot, executor, _ = pilot()
        autopilot.handle("ai", ai_event(process=bad_process(9)))
        autopilot.handle("ai", ai_event(process=ProcessInfo(10, 1, "evil.exe", TEMP, created=6)))
        self.assertEqual([c[1] for c in executor.calls], [9, 10])

    def test_undetermined_signature_means_no_action(self):
        autopilot, executor, reports = pilot(signed=None)
        autopilot.handle("ai", ai_event())
        self.assertEqual(executor.calls, [])
        self.assertTrue(any(r.action == "indéterminé" for r in reports))

    def test_signed_impostor_is_still_frozen(self):
        autopilot, executor, _ = pilot(signed=True)
        event = AIEvent("alerte", "x", 82, bad_process(), reasons=("IMPOSTEUR : nom système hors du dossier Windows",))
        autopilot.handle("ai", event)
        self.assertEqual(executor.calls, [("freeze", 9)])

    def test_resume_clears_budget_and_certainties_bypass_it(self):
        autopilot, executor, _ = pilot(max_actions=1)
        autopilot.handle("ai", ai_event(process=bad_process(1)))
        autopilot.handle("ai", ai_event(process=bad_process(2)))
        self.assertTrue(autopilot.paused)
        autopilot.pause(False)
        autopilot.handle("ai", ai_event(process=bad_process(3)))
        self.assertEqual([c[1] for c in executor.calls], [1, 3])
        autopilot.handle("findings", (Finding("/x/a", "Signature locale", "Critique", "r", "h"),))
        self.assertEqual(executor.calls[-1], ("neutralize", "/x/a"))

    def test_startup_with_valid_signature_is_left(self):
        autopilot, executor, _ = pilot(signed=True)
        with tempfile.NamedTemporaryFile() as program:
            entry = PersistenceEntry("registre", "Run", "mal", f'"{program.name}"')
            autopilot.handle("ai", AIEvent("alerte", "d", 70, entry=entry))
        self.assertEqual(executor.calls, [])

    def test_pause_blocks_actions(self):
        autopilot, executor, _ = pilot()
        autopilot.pause()
        autopilot.handle("ai", ai_event())
        self.assertEqual(executor.calls, [])

    def test_observation_mode_only_reports(self):
        autopilot, executor, reports = pilot(mode="observation")
        autopilot.handle("ai", ai_event())
        autopilot.handle("findings", (Finding("/x/a", "Signature locale", "Critique", "r", "h"),))
        self.assertEqual(executor.calls, [])
        self.assertTrue(reports)

    def test_patrol_feeds_findings_back(self):
        autopilot, executor, _ = pilot()
        found = Finding("/x/a", "Signature locale", "Critique", "r", "h")
        autopilot.scan = lambda paths, deep: [found]
        autopilot.patrol_targets = lambda: [Path("/x")]
        autopilot.patrol_once()
        _p, _n, kind, payload = autopilot._queue.get_nowait()
        autopilot.handle(kind, payload)
        self.assertEqual(executor.calls, [("neutralize", "/x/a")])

    def test_worker_thread_processes_queue(self):
        import time
        autopilot, executor, _ = pilot()
        autopilot.start()
        autopilot.submit_ai(ai_event())
        for _ in range(40):
            if executor.calls:
                break
            time.sleep(0.05)
        autopilot.stop()
        self.assertEqual(executor.calls, [("freeze", 9)])

    def test_mode_persistence(self):
        with tempfile.TemporaryDirectory() as name:
            self.assertEqual(load_mode(Path(name)), "équilibré")
            save_mode("offensif", Path(name))
            self.assertEqual(load_mode(Path(name)), "offensif")


class TrustTests(unittest.TestCase):
    def test_cache_and_failure_is_not_trusted(self):
        with tempfile.NamedTemporaryFile() as file:
            calls = []

            def runner(paths):
                calls.append(paths)
                return {paths[0]: "Valid"}

            trust = SignatureTrust(runner)
            self.assertTrue(trust.is_signed(file.name))
            self.assertTrue(trust.is_signed(file.name))
            self.assertEqual(len(calls), 1)
            broken = SignatureTrust(lambda paths: (_ for _ in ()).throw(OSError("panne")))
            self.assertIsNone(broken.is_signed(file.name))
            self.assertIsNone(broken.is_signed("/n/existe/pas"))
            empty = SignatureTrust(lambda paths: {paths[0]: ""})
            self.assertIsNone(empty.is_signed(file.name))
            self.assertEqual(len(empty._cache), 0)
            self.assertIs(SignatureTrust(lambda p: {p[0]: "NotSigned"}).is_signed(file.name), False)


if __name__ == "__main__":
    unittest.main()
