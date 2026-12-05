import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deep_analysis import pe_anomalies, suspicious_shortcut
from scanner import scan_paths
from signature_updates import parse_bazaar_csv
from system_targets import _FILE_IN_COMMAND


def fake_pe(name: bytes, flags: int) -> bytes:
    data = bytearray(512)
    data[:2] = b"MZ"
    data[0x3C:0x40] = (64).to_bytes(4, "little")
    data[64:68] = b"PE\0\0"
    data[70:72] = (1).to_bytes(2, "little")
    data[88:96] = name.ljust(8, b"\0")
    data[124:128] = flags.to_bytes(4, "little")
    return bytes(data)


class NewFeatureTests(unittest.TestCase):
    def test_pe_sections(self):
        self.assertEqual(pe_anomalies(fake_pe(b".text", 0x20000000), 64), [])
        self.assertEqual(len(pe_anomalies(fake_pe(b"UPX0", 0xA0000000), 64)), 2)
        self.assertEqual(pe_anomalies(b"MZ" + bytes(10), 4), [])

    def test_shortcut(self):
        bad = b"L\0\0\0" + "powershell.exe -w hidden -enc AAAA".encode("utf-16-le")
        self.assertTrue(suspicious_shortcut(bad))
        self.assertFalse(suspicious_shortcut(b"L\0\0\0" + "notepad.exe".encode("utf-16-le")))

    def test_rules_and_macro(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "a.bat").write_text("vssadmin delete shadows /all")
            (Path(folder) / "ok.bat").write_text("echo bonjour")
            with zipfile.ZipFile(Path(folder) / "d.docm", "w") as archive:
                archive.writestr("word/vbaProject.bin", b"abc")
            result = scan_paths([folder], use_cache=False)
        names = {(Path(f.path.split("!")[-1]).name, f.category) for f in result.findings}
        self.assertEqual(names, {("a.bat", "Règle locale"), ("vbaProject.bin", "Macro Office")})

    def test_bazaar_csv(self):
        text = '# header\n"2026-01-01", "' + "A" * 64 + '", "' + "b" * 32 + '"\n'
        self.assertEqual(parse_bazaar_csv(text), {"a" * 64})

    def test_command_paths(self):
        command = r'"C:\Program Files\A B\x.exe" -f C:\t\y.ps1'
        self.assertEqual(
            [m.group(0) for m in _FILE_IN_COMMAND.finditer(command)],
            [r"C:\Program Files\A B\x.exe", r"C:\t\y.ps1"],
        )


if __name__ == "__main__":
    unittest.main()
