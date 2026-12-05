import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import toolbox
from scanner import Finding


class ToolboxTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_baseline(self):
        folder = self.root / "d"
        folder.mkdir()
        (folder / "a").write_text("1")
        (folder / "b").write_text("2")
        with mock.patch.object(toolbox, "default_data_directory", lambda: self.root / "data"):
            toolbox.create_baseline(folder)
            self.assertIn("Aucun changement", toolbox.verify_baseline(folder)[0])
            (folder / "a").write_text("x")
            (folder / "b").unlink()
            (folder / "c").write_text("3")
            self.assertEqual(
                [line[:3] for line in toolbox.verify_baseline(folder)], ["[+]", "[-]", "[~]"]
            )

    def test_recent_and_hashes(self):
        (self.root / "a").write_bytes(b"abc")
        self.assertEqual(toolbox.recent_files([self.root]), (self.root / "a",))
        self.assertTrue(toolbox.file_hashes(self.root / "a")["sha256"].startswith("ba7816bf"))

    def test_hosts(self):
        hosts = self.root / "hosts"
        hosts.write_text("127.0.0.1 localhost\n6.6.6.6 update.microsoft.com # x\n")
        self.assertEqual(toolbox.check_hosts(hosts), ["[SUSPECT] update.microsoft.com -> 6.6.6.6"])

    def test_netstat(self):
        output = "  TCP 10.0.0.2:5 8.8.8.8:443 ESTABLISHED 42\n  TCP 0.0.0.0:80 0.0.0.0:0 LISTENING 4\n"
        lines = toolbox.parse_netstat(output, {"42": "app.exe"})
        self.assertEqual(len(lines), 2)
        self.assertIn("app.exe", lines[1])

    def test_report_escapes(self):
        target = self.root / "r.html"
        toolbox.html_report([Finding("<x>", "c", "Moyenne", "r", "")], target)
        self.assertIn("&lt;x&gt;", target.read_text(encoding="utf-8"))

    def test_passwords(self):
        self.assertEqual(len(toolbox.generate_password(24)), 24)
        self.assertIn("FAIBLE", toolbox.password_strength("azerty123")[0])
        self.assertIn("CORRECT", toolbox.password_strength(toolbox.generate_password())[0])

    def test_sizes_and_duplicates(self):
        (self.root / "a").write_bytes(b"x" * 100)
        (self.root / "b").write_bytes(b"x" * 100)
        (self.root / "c").write_bytes(b"y" * 100)
        lines = toolbox.duplicate_files(self.root)
        self.assertEqual(len(lines), 3)
        self.assertEqual(len(toolbox.biggest_files(self.root)), 3)
        self.assertTrue(toolbox.disk_usage())

    def test_ports(self):
        output = "  TCP 0.0.0.0:80 0.0.0.0:0 LISTENING 4\n  TCP 1.1.1.1:5 2.2.2.2:443 ESTABLISHED 9\n"
        self.assertEqual(len(toolbox.parse_ports(output, {})), 1)

    def test_block_file(self):
        (self.root / "m").write_bytes(b"abc")
        with mock.patch.object(toolbox, "default_data_directory", lambda: self.root / "data"):
            target, digest = toolbox.block_file(self.root / "m", self.root / "none.json")
        self.assertIn(digest, toolbox.load_signatures(target))


if __name__ == "__main__":
    unittest.main()
