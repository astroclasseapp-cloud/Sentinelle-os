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


class StorageAndUpdateTest(unittest.TestCase):
    LSBLK = '{"blockdevices":[{"name":"sr0","path":"/dev/sr0","size":1700000000,"type":"rom"},' \
            '{"name":"vda","path":"/dev/vda","size":8589934592,"type":"disk","rm":false,"mountpoints":[null],"fstype":null},' \
            '{"name":"vdb","path":"/dev/vdb","size":8589934592,"type":"disk","rm":false,"mountpoints":["/run/media"],"fstype":"iso9660"},' \
            '{"name":"vdc","path":"/dev/vdc","size":1073741824,"type":"disk","rm":false,"mountpoints":[null],"fstype":null},' \
            '{"name":"vdd","path":"/dev/vdd","size":8589934592,"type":"disk","rm":false,"mountpoints":[null],"fstype":"ext4","label":"SNDATA"}]}'

    def test_parse_and_rules(self):
        from winos import storage
        disks = {d.path: d for d in storage.parse_lsblk(self.LSBLK)}
        self.assertNotIn("/dev/sr0", disks)
        self.assertIsNone(storage.check_formattable(disks["/dev/vda"]))
        self.assertIn("utilisé", storage.check_formattable(disks["/dev/vdb"]))
        self.assertIn("trop petit", storage.check_formattable(disks["/dev/vdc"]))
        self.assertEqual(disks["/dev/vdd"].label, "SNDATA")
        self.assertEqual(storage.parse_lsblk("pas du json"), [])

    def test_format_disk_refuses_unsafe_and_calls_mkfs(self):
        from winos import storage
        disks = {d.path: d for d in storage.parse_lsblk(self.LSBLK)}
        calls = []
        class R:  # faux résultat de subprocess.run
            returncode = 0; stdout = ""; stderr = ""
        self.assertIsNotNone(storage.format_disk(disks["/dev/vdb"], runner=lambda *a, **k: calls.append(a)))
        self.assertEqual(calls, [])
        self.assertIsNone(storage.format_disk(disks["/dev/vda"], runner=lambda cmd, **k: (calls.append(cmd), R())[1]))
        self.assertEqual(calls[0][:4], ["mkfs.ext4", "-F", "-L", "SNDATA"])

    def test_stage_update_marks_ready_last(self):
        import tempfile
        from pathlib import Path
        from winos.apps import updates
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            (data / "update").mkdir()
            (data / "update" / "system.new").write_bytes(b"x")
            self.assertEqual(updates.pending_version(data), "")
            updates.stage_update(data / "update" / "system.new", "v2.0", data)
            self.assertEqual(updates.pending_version(data), "v2.0")
            self.assertFalse((data / "update" / "system.new").exists())

    def test_pick_system_asset(self):
        from winos.apps import updates
        rel = {"assets": [{"name": "system.squashfs", "browser_download_url": "https://github.com/a/b/releases/download/v1/system.squashfs"},
                          {"name": "evil.squashfs", "browser_download_url": "https://evil.example/x.squashfs"}]}
        self.assertEqual(updates.pick_system_asset(rel)["name"], "system.squashfs")
        self.assertIsNone(updates.pick_system_asset({"assets": [rel["assets"][1]]}))


class OobeTest(unittest.TestCase):
    def test_validation(self):
        from winos.apps import oobe
        self.assertIsNone(oobe.validate_name("Robin"))
        self.assertIsNotNone(oobe.validate_name(""))
        self.assertIsNotNone(oobe.validate_name("a/b;rm"))
        self.assertIsNone(oobe.validate_password("", ""))
        self.assertIsNotNone(oobe.validate_password("abc", "abc"))
        self.assertIsNotNone(oobe.validate_password("abcd", "abce"))
        self.assertIsNone(oobe.validate_password("abcd", "abcd"))

    def test_hash_roundtrip_and_config(self):
        from winos.apps import oobe
        stored = oobe.hash_password("secret", salt=b"0123456789abcdef")
        self.assertTrue(oobe.check_password("secret", stored))
        self.assertFalse(oobe.check_password("Secret", stored))
        self.assertNotIn("secret", stored)
        cfg = oobe.build_config({"theme": "dark"}, "fr", "Europe/Paris", " Robin ", "")
        self.assertTrue(cfg["oobe_done"] and cfg["username"] == "Robin" and cfg["password_hash"] == "" and cfg["theme"] == "dark")
