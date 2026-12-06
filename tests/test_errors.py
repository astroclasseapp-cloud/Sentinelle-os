"""Tests des fenêtres d'erreur, du journal d'erreurs et des composants natifs (C, C++, assembleur)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from winos import errors

SRC = Path(__file__).resolve().parent.parent / "linux-os" / "src"


class LogTests(unittest.TestCase):
    def test_log_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            errors.LOG_DIR, errors.LOG_FILE = Path(tmp), Path(tmp) / "errors.log"
            errors.log_error("test", "boom")
            self.assertIn("boom", errors.LOG_FILE.read_text())
            errors.LOG_FILE.write_bytes(b"x" * (errors.MAX_LOG + 10))
            errors.log_error("test", "après rotation")
            self.assertTrue((Path(tmp) / "errors.log.1").exists())
            self.assertIn("après rotation", errors.LOG_FILE.read_text())

    def test_notify_without_fifo_is_silent(self) -> None:
        os.environ["SENTINELLE_NOTIFY_FIFO"] = "/nonexistent/fifo"
        errors.notify_system("a", "b")  # ne doit pas lever


@unittest.skipUnless(shutil.which("gcc") and shutil.which("g++"), "compilateurs absents")
class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.mkdtemp()

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def build(self, *cmd: str) -> None:
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "", "aucun avertissement de compilation attendu")

    def test_all_compile_without_warnings(self) -> None:
        self.build("gcc", "-O2", "-Wall", "-Wextra", "-o", f"{self.tmp}/init", str(SRC / "sentinelle_init.c"))
        self.build("gcc", "-O2", "-Wall", "-Wextra", "-o", f"{self.tmp}/crash", str(SRC / "sentinelle_crash.c"))
        self.build("g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-o", f"{self.tmp}/watchd", str(SRC / "sentinelle_watchd.cpp"))

    @unittest.skipUnless(os.uname().machine == "x86_64", "assembleur x86-64")
    def test_cpuinfo_assembly(self) -> None:
        self.build("gcc", "-nostdlib", "-static", "-o", f"{self.tmp}/cpuinfo", str(SRC / "cpuinfo.S"))
        out = subprocess.run([f"{self.tmp}/cpuinfo"], capture_output=True, text=True, timeout=5).stdout
        values = dict(line.split("=", 1) for line in out.splitlines())
        self.assertTrue(values["vendor"])
        self.assertIn("features", values)
        self.assertRegex(values["vendor"], r"^[A-Za-z ]{12}$")

    def test_crash_handler_writes_report(self) -> None:
        self.build("gcc", "-O2", "-Wall", "-Wextra", "-DCRASH_TEST", "-o", f"{self.tmp}/crash2", str(SRC / "sentinelle_crash.c"))
        # le programme écrit dans /var/crash : on ne le lance que si on est root (conteneur de test)
        if os.geteuid() != 0:
            self.skipTest("nécessite root pour écrire /var/crash")
        proc = subprocess.run([f"{self.tmp}/crash2", "4242", "11", "mon;prog", "1700000000"], input=b"coredump", capture_output=True, timeout=5)
        self.assertEqual(proc.returncode, 0)
        reports = list(Path("/var/crash").glob("mon_prog.4242.*.txt"))
        self.assertTrue(reports, "rapport attendu avec nom assaini")
        text = reports[0].read_text()
        self.assertIn("SIGSEGV", text)
        for report in reports:
            report.unlink()

    def test_watchd_once_runs(self) -> None:
        self.build("g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-o", f"{self.tmp}/watchd2", str(SRC / "sentinelle_watchd.cpp"))
        self.assertEqual(subprocess.run([f"{self.tmp}/watchd2", "--once"], timeout=15).returncode, 0)


if __name__ == "__main__":
    unittest.main()


class SentinelleSumTest(unittest.TestCase):
    """Le code assembleur sentinelle_hash.S doit donner les valeurs de référence connues."""

    @classmethod
    def setUpClass(cls):
        import subprocess, tempfile, os
        src = os.path.join(os.path.dirname(__file__), "..", "linux-os", "src")
        cls.tmp = tempfile.mkdtemp()
        cls.exe = os.path.join(cls.tmp, "sum")
        subprocess.run(["gcc", "-O2", "-o", cls.exe, os.path.join(src, "sentinelle_sum.c"), os.path.join(src, "sentinelle_hash.S")], check=True)

    def test_known_vectors(self):
        from winos import native
        import os
        path = os.path.join(self.tmp, "v")
        open(path, "wb").write(b"123456789")
        h = native.file_hashes(path, self.exe)
        self.assertEqual(h["crc32c"], "e3069283")
        self.assertEqual(h["fnv1a"], "06d5573923c6cdfc")

    def test_empty_and_missing(self):
        from winos import native
        import os
        path = os.path.join(self.tmp, "e")
        open(path, "wb").close()
        self.assertEqual(native.file_hashes(path, self.exe)["crc32c"], "00000000")
        self.assertIsNone(native.file_hashes(os.path.join(self.tmp, "absent"), self.exe))

    def test_unaligned_lengths_match_reference(self):
        from winos import native
        import os
        def ref(data):
            crc = 0xFFFFFFFF
            for b in data:
                crc ^= b
                for _ in range(8):
                    crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
            return "%08x" % (crc ^ 0xFFFFFFFF)
        for n in (1, 7, 8, 9, 15, 100):
            data = bytes((i * 13 + 5) & 255 for i in range(n))
            path = os.path.join(self.tmp, f"f{n}")
            open(path, "wb").write(data)
            self.assertEqual(native.file_hashes(path, self.exe)["crc32c"], ref(data), n)
