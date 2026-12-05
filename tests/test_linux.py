import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import linux_tools
from linuxsys import LinuxBackend, parse_stat

LINUX = sys.platform.startswith("linux")


class ParseTests(unittest.TestCase):
    def test_parse_stat_with_tricky_name(self):
        name, parent, started = parse_stat("42 (my (weird) proc) S 7 42 42 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 12345 1 2")
        self.assertEqual((name, parent, started), ("my (weird) proc", 7, 12345))

    def test_parse_net_tcp(self):
        header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        line = "   0: 0100007F:1F90 0101A8C0:0050 01 00000000:00000000 00:00000000 00000000  1000        0 98765 1 0000"
        listening = "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000"
        self.assertEqual(linux_tools.parse_net_tcp(header + line + "\n" + listening), {"98765": "192.168.1.1:80"})


@unittest.skipUnless(LINUX, "Linux seulement")
class BackendTests(unittest.TestCase):
    def test_lists_itself(self):
        backend = LinuxBackend()
        me = next(p for p in backend.detailed_processes([os.getpid()]))
        self.assertEqual(me.pid, os.getpid())
        self.assertIn("python", me.image.lower() + me.name.lower())
        self.assertTrue(any(p.pid == os.getpid() for p in backend.processes()))

    def test_suspend_resume_terminate_child(self):
        backend = LinuxBackend()
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            info = next(p for p in backend.processes() if p.pid == child.pid)
            backend.suspend(info)
            deadline = time.time() + 3
            while True:  # le signal est pris en compte de façon asynchrone
                state = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
                if state == "T" or time.time() > deadline:
                    break
                time.sleep(0.02)
            self.assertEqual(state, "T")
            backend.resume(info)
            backend.terminate(info)
            self.assertIsNotNone(child.wait(timeout=5))
        finally:
            child.kill()
            child.wait()

    def test_refuses_pid_reuse_and_protected(self):
        backend = LinuxBackend()
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            info = next(p for p in backend.processes() if p.pid == child.pid)
            from dataclasses import replace
            with self.assertRaises(OSError):
                backend.terminate(replace(info, created=info.created + 1))
            with self.assertRaises(OSError):
                backend.terminate(replace(info, pid=1))
            with self.assertRaises(OSError):
                backend.terminate(replace(info, pid=os.getpid()))
            self.assertIsNone(child.poll())
        finally:
            child.kill()
            child.wait()

    def test_autostart_disable_and_restore(self):
        with tempfile.TemporaryDirectory() as folder:
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": folder}):
                autostart = Path(folder, "autostart")
                autostart.mkdir()
                entry_file = autostart / "evil.desktop"
                entry_file.write_text("[Desktop Entry]\nExec=/tmp/evil\n")
                backend = LinuxBackend()
                entries, _errors = backend.persistence(include_system=False)
                entry = next(e for e in entries if e.name == "evil.desktop")
                record = backend.describe_persistence(entry, Path(folder, "backup"))
                backend.apply_disable(record)
                self.assertFalse(entry_file.exists())
                backend.restore_persistence(record)
                self.assertTrue(entry_file.exists())


class QuarantineLocalTests(unittest.TestCase):
    def test_roundtrip_through_store(self):
        with tempfile.TemporaryDirectory() as data:
            with mock.patch.dict(os.environ, {"XDG_DATA_HOME": data, "LOCALAPPDATA": data}):
                if os.name == "nt":
                    self.skipTest("DPAPI utilisé sous Windows")
                import quarantine
                payload = os.urandom(200_000)
                self.assertEqual(quarantine._dpapi_transform(quarantine._dpapi_transform(payload, False), True), payload)
                encrypted = quarantine._dpapi_transform(b"X5O!P%@AP", False)
                self.assertNotIn(b"X5O!P", encrypted)
                with self.assertRaises(ValueError):
                    quarantine._dpapi_transform(encrypted[:-1] + bytes([encrypted[-1] ^ 1]), True)
                self.assertEqual(oct(Path(data, "Sentinelle", "Quarantine", "local.key").stat().st_mode & 0o777), "0o600")


class StartupLinuxTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "Linux")
    def test_register_unregister(self):
        from sos import startup
        with tempfile.TemporaryDirectory() as folder:
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": folder}):
                self.assertFalse(startup.is_registered())
                self.assertTrue(startup.register())
                self.assertTrue(startup.is_registered())
                text = startup.desktop_file().read_text()
                self.assertIn("--background", text)
                self.assertTrue(startup.unregister())
                self.assertFalse(startup.is_registered())


class AuditLinuxTests(unittest.TestCase):
    @unittest.skipUnless(LINUX, "Linux seulement")
    def test_audit_shape(self):
        rows = linux_tools.security_audit()
        self.assertGreater(len(rows), 5)
        for name, state, advice in rows:
            self.assertIn(state, ("OK", "À CORRIGER", "INCONNU"))
            if state == "OK":
                self.assertEqual(advice, "")

    def test_block_program_without_connection_is_refused(self):
        with mock.patch.object(linux_tools, "established_connections", return_value={}):
            with self.assertRaises(OSError):
                linux_tools.block_program("/bin/true")


class LiveSessionTests(unittest.TestCase):
    def test_live_mode_requests_real_poweroff(self):
        try:
            from sos import session
        except ImportError:
            self.skipTest("Tk indisponible")
        written = {}
        fake = mock.Mock()
        fake.desktop = mock.Mock()
        with mock.patch.dict(os.environ, {"SENTINELLE_LIVE": "1"}), \
                mock.patch.object(session.Path, "write_text", lambda self_, text, *a, **k: written.update({str(self_): text})):
            session.Session.session_ended(fake, "reboot")
        self.assertEqual(written, {"/run/sentinelle-action": "reboot"})
        fake.root.destroy.assert_called_once()


if __name__ == "__main__":
    unittest.main()
