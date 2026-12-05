import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import analysis_tools
from canary import CanaryStore
from realtime import RealtimeGuard
from remediation import (Neutralizer, PersistenceBackups, command_references,
                         protection_reason, related_processes)
from threats import extra_threats
from winsys import PersistenceEntry, ProcessInfo


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class FakeBackend:
    def __init__(self, processes=(), entries=(), admin=False):
        self.items, self.entries, self.admin = list(processes), list(entries), admin
        self.calls = []
        self.reboot = []

    def detailed_processes(self):
        return self.items

    def suspend(self, process):
        self.calls.append(("suspend", process.pid))

    def terminate(self, process):
        self.calls.append(("terminate", process.pid))

    def persistence(self):
        return self.entries, []

    def describe_persistence(self, entry, folder):
        return {"kind": entry.kind, "name": entry.name, "command": entry.command}

    def apply_disable(self, record):
        self.calls.append(("disable", record["name"]))

    def resume(self, process):
        self.calls.append(("resume", process.pid))

    def restore_persistence(self, record):
        self.calls.append(("restore", record["name"]))

    def is_admin(self):
        return self.admin

    def clear_attributes(self, path):
        pass

    def take_ownership(self, path):
        self.calls.append(("own", str(path)))

    def delete_on_reboot(self, path):
        self.reboot.append(path)


class FakeStore:
    """Imite QuarantineStore : copie puis tente de retirer l'original."""

    def __init__(self, removes=True, fails=None):
        self.removes, self.fails, self.copies = removes, fails, []

    def quarantine_file(self, path, expected_sha256=None):
        if self.fails:
            raise self.fails
        data = Path(path).read_bytes()
        assert expected_sha256 == hashlib.sha256(data).hexdigest()
        self.copies.append(data)
        if self.removes:
            Path(path).unlink()
            return None, True, None
        return None, False, "accès refusé"


class NeutralizerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name).resolve()
        self.target = self.folder / "virus.exe"
        self.target.write_bytes(b"MZ-faux")

    def run_it(self, backend, store, expected="auto"):
        engine = Neutralizer(backend, store, PersistenceBackups(self.folder / "b"), pause=0)
        return engine.neutralize(
            self.target, digest(self.target) if expected == "auto" else expected
        )

    def test_full_sequence_order(self):
        process = ProcessInfo(5000, 1, "virus.exe", str(self.target), created=1)
        child = ProcessInfo(5001, 5000, "aide.exe", "/x/aide.exe", created=2)
        entry = PersistenceEntry("registre", "Run", "mal", f'"{self.target}" -s')
        backend = FakeBackend([process, child], [entry])
        report = self.run_it(backend, FakeStore())
        self.assertTrue(report.removed and report.quarantined)
        self.assertEqual(report.verdict, "NEUTRALISÉ")
        names = [call[0] for call in backend.calls]
        self.assertEqual(names, ["suspend", "suspend", "disable", "terminate", "terminate"])

    def test_original_left_by_quarantine_is_removed(self):
        report = self.run_it(FakeBackend(), FakeStore(removes=False))
        self.assertTrue(report.removed)
        self.assertFalse(self.target.exists())

    def test_locked_file_is_renamed_then_scheduled_for_reboot(self):
        backend = FakeBackend()
        with mock.patch.object(Path, "unlink", side_effect=PermissionError("verrou")):
            report = self.run_it(backend, FakeStore(removes=False))
        self.assertTrue(report.pending_reboot)
        self.assertFalse(report.removed)
        self.assertFalse(self.target.exists())
        self.assertTrue(str(backend.reboot[0]).endswith(".neutralise"))
        self.assertTrue(report.needs_admin)

    def test_changed_file_is_untouched(self):
        backend = FakeBackend([ProcessInfo(5000, 1, "virus.exe", str(self.target))])
        report = self.run_it(backend, FakeStore(), expected="0" * 64)
        self.assertTrue(self.target.exists())
        self.assertEqual(backend.calls, [])
        self.assertFalse(report.removed)

    def test_failed_copy_never_deletes(self):
        report = self.run_it(FakeBackend(), FakeStore(fails=OSError("disque plein")))
        self.assertTrue(self.target.exists())
        self.assertFalse(report.removed)
        self.assertIn("ÉCHEC", report.verdict)

    def test_file_removed_by_another_antivirus(self):
        target = self.target

        class Vanishing(FakeStore):
            def quarantine_file(self, path, expected_sha256=None):
                os.remove(target)
                raise FileNotFoundError("disparu")

        report = self.run_it(FakeBackend(), Vanishing())
        self.assertTrue(report.removed)
        self.assertIn("disparu", report.verdict)

    def test_symlink_and_directory_refused(self):
        link = self.folder / "lien.exe"
        try:
            link.symlink_to(self.target)
        except OSError:
            self.skipTest("liens indisponibles")
        engine = Neutralizer(FakeBackend(), FakeStore(), pause=0)
        self.assertFalse(engine.neutralize(link).removed)
        self.assertFalse(engine.neutralize(self.folder).removed)
        self.assertTrue(self.target.exists())

    def test_windows_folder_is_protected(self):
        with mock.patch.dict(os.environ, {"SystemRoot": str(self.folder)}):
            self.assertIsNotNone(protection_reason(self.target))
            self.assertIsNone(protection_reason(self.folder / "Temp" / "a.exe"))

    def test_sentinelle_files_are_protected(self):
        import remediation

        self.assertIsNotNone(protection_reason(remediation.__file__))

    def test_command_matching_is_exact(self):
        path = r"C:\Users\a\x.exe"
        self.assertTrue(command_references(f'"{path}" /s', path))
        self.assertTrue(command_references(f"rundll32 {path},Entree", path))
        self.assertFalse(command_references(path + ".bak", path))
        self.assertFalse(command_references(r"D:\copie" + path, path))

    def test_critical_and_own_processes_are_spared(self):
        path = r"C:\Users\a\x.ps1"
        items = [
            ProcessInfo(10, 1, "powershell.exe", "p", f"powershell -File {path}", 5),
            ProcessInfo(11, 10, "explorer.exe", "e", created=6),
            ProcessInfo(12, 10, "vieux.exe", "v", created=1),
            ProcessInfo(os.getpid(), 10, "moi.exe", "m", created=9),
            ProcessInfo(13, 10, "fils.exe", "f", created=7),
        ]
        found = {p.pid for p in related_processes(items, path, {os.getpid()})}
        self.assertEqual(found, {10, 13})

    def test_persistence_backup_roundtrip(self):
        backups = PersistenceBackups(self.folder / "b")
        backend = FakeBackend()
        backups.disable(backend, PersistenceEntry("tache", "\\", "t", "x"))
        self.assertEqual(len(backups.load()), 1)
        records = backups.load()
        self.assertTrue(records[0]["id"])
        backups.restore(backend, records[0]["id"])
        self.assertEqual(backups.load(), [])
        with self.assertRaises(ValueError):
            backups.restore(backend, "inconnu")

    def test_disabled_entry_is_refused(self):
        backups = PersistenceBackups(self.folder / "b")
        with self.assertRaises(ValueError):
            backups.disable(FakeBackend(), PersistenceEntry("tache", "\\", "t", "x", enabled=False))

    def test_startup_folder_file_is_quarantined_not_moved(self):
        entry = PersistenceEntry("dossier", str(self.folder), "virus.exe", str(self.target))
        backend = FakeBackend(entries=[entry])
        report = self.run_it(backend, FakeStore())
        self.assertTrue(report.quarantined and report.removed)
        self.assertNotIn(("disable", "virus.exe"), backend.calls)

    def test_failed_kill_resumes_process(self):
        class Stubborn(FakeBackend):
            def terminate(self, process):
                raise OSError("refusé")

        process = ProcessInfo(5000, 1, "virus.exe", str(self.target), created=1)
        backend = Stubborn([process])
        self.run_it(backend, FakeStore())
        self.assertIn(("resume", 5000), backend.calls)

    def test_unattended_refuses_restored_file(self):
        from remediation import AllowList

        allowed = AllowList(self.folder / "a")
        allowed.add(digest(self.target))
        engine = Neutralizer(FakeBackend(), FakeStore(), PersistenceBackups(self.folder / "b"),
                             pause=0, allowed=allowed)
        report = engine.neutralize(self.target, digest(self.target), unattended=True)
        self.assertTrue(self.target.exists())
        self.assertFalse(report.removed)

    def test_unattended_refuses_installed_programs(self):
        with mock.patch.dict(os.environ, {"ProgramFiles": str(self.folder)}):
            engine = Neutralizer(FakeBackend(), FakeStore(), pause=0)
            report = engine.neutralize(self.target, digest(self.target), unattended=True)
        self.assertTrue(self.target.exists())
        self.assertFalse(report.removed)

    def test_symlink_into_protected_folder_is_protected(self):
        link = self.folder / "lien"
        windows = self.folder / "Windows"
        windows.mkdir()
        try:
            link.symlink_to(windows, target_is_directory=True)
        except OSError:
            self.skipTest("liens indisponibles")
        (windows / "a.exe").write_bytes(b"x")
        with mock.patch.dict(os.environ, {"SystemRoot": str(windows)}):
            self.assertIsNotNone(protection_reason(link / "a.exe"))


class GuardTests(unittest.TestCase):
    def test_new_file_reported_once_when_stable(self):
        with tempfile.TemporaryDirectory() as name:
            events = []
            guard = RealtimeGuard([Path(name)], events.append, drives=lambda: set())
            guard.prime()
            analysis_tools.create_eicar(name)
            guard.poll()
            self.assertEqual(events, [])
            guard.poll()
            guard.poll()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].findings[0].category, "Test antivirus")

    def test_canary_change_alerts_once_and_remove_keeps_evidence(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name) / "docs"
            folder.mkdir()
            store = CanaryStore(Path(name) / "data")
            self.assertEqual(store.place([folder]), 4)
            self.assertEqual(store.place([folder]), 0)
            victim = next(folder.iterdir())
            victim.write_bytes(b"chiffre")
            events = []
            guard = RealtimeGuard([], events.append, drives=lambda: set(), canaries=store)
            guard.poll()
            guard.poll()
            self.assertEqual(len(events), 1)
            self.assertEqual(store.remove(), 3)
            self.assertTrue(victim.exists())


class GuardRobustnessTests(unittest.TestCase):
    def test_eicar_only_when_file_is_the_test(self):
        from realtime import is_eicar_file

        with tempfile.TemporaryDirectory() as name:
            real = analysis_tools.create_eicar(name)
            self.assertTrue(is_eicar_file(str(real)))
            big = Path(name) / "boite.mbox"
            big.write_bytes(b"From: x\n" + real.read_bytes() + b"\n" * 500)
            self.assertFalse(is_eicar_file(str(big)))

    def test_vanished_file_does_not_cancel_batch(self):
        with tempfile.TemporaryDirectory() as name:
            events = []
            guard = RealtimeGuard([], events.append, drives=lambda: set())
            real = analysis_tools.create_eicar(name)
            retry = guard._scan([str(real), str(Path(name) / "disparu.exe")], "test")
            self.assertEqual(retry, set())
            self.assertEqual(events[0].findings[0].category, "Test antivirus")

    def test_unexpected_error_reports_stop(self):
        events = []
        guard = RealtimeGuard([], events.append, interval=0.01, drives=lambda: set())
        guard.poll = lambda: (_ for _ in ()).throw(RuntimeError("panne"))
        guard.start()
        import time
        time.sleep(0.2)
        guard.stop()
        time.sleep(0.1)
        self.assertTrue(any(e.kind == "erreur" for e in events))
        self.assertEqual(events[-1].kind, "arret")

    def test_exclamation_mark_in_filename_is_not_archive(self):
        from scanner import is_archive_member

        with tempfile.TemporaryDirectory() as name:
            file = Path(name) / "virus!.exe"
            file.write_bytes(b"x")
            self.assertFalse(is_archive_member(str(file)))
            self.assertTrue(is_archive_member(str(Path(name) / "a.zip") + "!x.txt"))


class DetectionTests(unittest.TestCase):
    def categories(self, name, data):
        return {item[0] for item in extra_threats(name, data, data.lower())}

    def test_new_detections(self):
        self.assertIn("Nom trompeur", self.categories("a\u202egpj.exe", b"x"))
        program = bytearray(b"MZ" + b"\0" * 200)
        program[0x3C] = 0x80
        program[0x80:0x84] = b"PE\0\0"
        self.assertIn("Exécutable déguisé", self.categories("photo.jpg", bytes(program)))

    def test_plain_text_is_clean(self):
        self.assertEqual(self.categories("notes.txt", b"Liste de courses : pain, lait."), set())


class AnalysisToolTests(unittest.TestCase):
    def test_location_risks(self):
        with mock.patch.dict(os.environ, {"SystemRoot": r"C:\Windows"}):
            risks = analysis_tools.location_risks(r"C:\Users\a\AppData\Local\Temp\svchost.exe")
            self.assertEqual(len(risks), 2)
            self.assertEqual(
                analysis_tools.location_risks(r"C:\Windows\System32\svchost.exe"), []
            )

    def test_report_strings_eicar(self):
        with tempfile.TemporaryDirectory() as name:
            file = analysis_tools.create_eicar(name)
            self.assertEqual(file.stat().st_size, 68)
            with self.assertRaises(FileExistsError):
                analysis_tools.create_eicar(name)
            self.assertIn("68", "".join(analysis_tools.file_report(file)))
            file.write_bytes(b"\0\0http://exemple.test/x\0")
            self.assertTrue(any("exemple.test" in s for s in analysis_tools.extract_strings(file)))

    def test_audit_parsing(self):
        rows = analysis_tools.parse_audit("Pare-feu|False|Activer\nUAC|True|x\nbruit")
        self.assertEqual(rows, [("Pare-feu", "À CORRIGER", "Activer"), ("UAC", "OK", "")])


if __name__ == "__main__":
    unittest.main()
