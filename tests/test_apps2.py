"""Tests des applications utilitaires : archives (sécurité), tâches, enregistreur, observateur, périphériques, météo."""

import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from winos.apps import archive, devmgr, eventlog, recorder, sysinfo, todo, weather


class ArchiveTests(unittest.TestCase):
    def test_zip_slip_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.zip"
            with zipfile.ZipFile(bad, "w") as zf:
                zf.writestr("../evil.txt", "x")
            with self.assertRaises(ValueError):
                archive.extract(bad, Path(tmp) / "out")
            self.assertFalse((Path(tmp) / "evil.txt").exists())

    def test_roundtrip_zip_and_tar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "a.txt").write_text("bonjour")
            for name in ("t.zip", "t.tar.gz"):
                self.assertEqual(archive.create([base / "a.txt"], base / name), 1)
                out = base / ("out_" + name)
                self.assertEqual(archive.extract(base / name, out), 1)
                self.assertEqual((out / "a.txt").read_text(), "bonjour")

    def test_tar_links_skipped_and_unknown_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            path = base / "l.tar"
            with tarfile.open(path, "w") as tf:
                info = tarfile.TarInfo("lien")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
                data = b"ok"
                f = tarfile.TarInfo("f.txt")
                f.size = len(data)
                tf.addfile(f, io.BytesIO(data))
            archive.extract(path, base / "o")
            self.assertFalse((base / "o" / "lien").exists())
            self.assertTrue((base / "o" / "f.txt").exists())
            (base / "x.bin").write_bytes(b"pas une archive")
            with self.assertRaises(ValueError):
                archive.list_archive(base / "x.bin")


class SmallLogicTests(unittest.TestCase):
    def test_todo_due_parsing(self) -> None:
        self.assertEqual(todo.parse_due("25/12/2026"), "2026-12-25")
        self.assertEqual(todo.parse_due("2026-01-02"), "2026-01-02")
        self.assertEqual(todo.parse_due(""), "")
        self.assertRegex(todo.parse_due("25/12"), r"^\d{4}-12-25$")
        with self.assertRaises(ValueError):
            todo.parse_due("31/02/2026")
        with self.assertRaises(ValueError):
            todo.parse_due("n'importe quoi")

    def test_recorder_helpers(self) -> None:
        self.assertEqual(recorder.format_duration(75), "01:15")
        self.assertTrue(recorder.next_name(Path("/x")).name.endswith(".wav"))

    def test_eventlog_classify(self) -> None:
        self.assertEqual(eventlog.classify("usb 1-1: device descriptor read/64, error -71"), "Erreur")
        self.assertEqual(eventlog.classify("WARNING: something"), "Avertissement")
        self.assertEqual(eventlog.classify("Linux version 6.12"), "Information")

    def test_devmgr_parsers(self) -> None:
        text = "00:02.0 VGA compatible controller: Red Hat QXL\n00:03.0 Ethernet controller: Intel 82540EM\nbruit sans deux-points"
        self.assertEqual(devmgr.parse_lspci(text)[0], ("VGA compatible controller", "Red Hat QXL"))
        self.assertEqual(len(devmgr.parse_lspci(text)), 2)
        self.assertEqual(devmgr.parse_lsmod("Module Size Used by\nnf_tables 100 0\nloop 10 1\n"), ["nf_tables", "loop"])

    def test_sysinfo_helpers(self) -> None:
        self.assertEqual(sysinfo.uptime_text(3661), "01:01:01")
        self.assertEqual(sysinfo.uptime_text(90061), "1 j 01:01:01")
        self.assertTrue(sysinfo.collect())

    def test_weather_codes(self) -> None:
        self.assertEqual(weather.describe(0), "Ciel dégagé")
        self.assertEqual(weather.describe(999), "Conditions variables")


if __name__ == "__main__":
    unittest.main()
