import hashlib
import json
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scanner import EICAR_TEST_PATTERN, scan_directory


class ScanDirectoryTests(unittest.TestCase):
    def test_default_rule_detects_wannacry_text(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            sample = Path(temporary_directory) / "message.txt"
            sample.write_text("wanna cry", encoding="utf-8")

            result = scan_directory(temporary_directory, workers=1)

            self.assertTrue(
                any(
                    finding.category == "Règle locale"
                    and finding.path == str(sample)
                    for finding in result.findings
                )
            )

    def test_detects_eicar_and_returns_sha256(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            sample = Path(temporary_directory) / "eicar.bin"
            sample.write_bytes(EICAR_TEST_PATTERN)

            result = scan_directory(temporary_directory, workers=1)

            self.assertEqual(result.scanned, 1)
            self.assertEqual(len(result.findings), 1)
            self.assertEqual(result.findings[0].category, "Test antivirus")
            self.assertEqual(
                result.findings[0].sha256,
                hashlib.sha256(EICAR_TEST_PATTERN).hexdigest(),
            )

    def test_detects_pattern_split_across_chunks(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            sample = Path(temporary_directory) / "split.bin"
            sample.write_bytes(
                b"x" * (1024 * 1024 - 10) + EICAR_TEST_PATTERN
            )

            result = scan_directory(temporary_directory, workers=1)

            self.assertEqual(len(result.findings), 1)
            self.assertEqual(result.findings[0].category, "Test antivirus")

    def test_script_heuristic_requires_multiple_markers(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "plain.ps1").write_text(
                "Write-Output 'hello'", encoding="utf-8"
            )
            (root / "review.ps1").write_text(
                "[Convert]::FromBase64String('YQ=='); "
                "Invoke-Expression $x",
                encoding="utf-8",
            )

            result = scan_directory(root, workers=1)

            self.assertEqual(result.scanned, 2)
            self.assertEqual(len(result.findings), 1)
            self.assertEqual(result.findings[0].category, "Script à vérifier")
            self.assertTrue(result.findings[0].path.endswith("review.ps1"))

    def test_rejects_a_file_instead_of_a_directory(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            sample = Path(temporary_directory) / "sample.txt"
            sample.write_text("hello", encoding="utf-8")

            with self.assertRaises(NotADirectoryError):
                scan_directory(sample)

    def test_pre_cancelled_scan_does_not_read_files(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            (Path(temporary_directory) / "sample.txt").write_text(
                "hello", encoding="utf-8"
            )
            cancel_event = threading.Event()
            cancel_event.set()

            result = scan_directory(
                temporary_directory,
                cancel_event=cancel_event,
                workers=1,
            )

            self.assertTrue(result.cancelled)
            self.assertEqual(result.scanned, 0)

    def test_local_sha256_signature_matches_content(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            sample = root / "sample.bin"
            sample.write_bytes(b"known local test signature")
            signature_file = root / "hashes.json"
            signature_file.write_text(
                json.dumps(
                    {"sha256": [hashlib.sha256(sample.read_bytes()).hexdigest()]}
                ),
                encoding="utf-8",
            )

            result = scan_directory(root, signature_file=signature_file, workers=1)

            self.assertEqual(len(result.findings), 1)
            self.assertEqual(result.findings[0].category, "Signature locale")
            self.assertEqual(result.findings[0].severity, "Critique")

    def test_reports_invalid_local_hash_signatures(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "sample.bin").write_bytes(b"sample")
            signature_file = root / "hashes.json"
            signature_file.write_text(
                '{"sha256": ["not-a-sha256"]}', encoding="utf-8"
            )

            with self.assertRaises(ValueError):
                scan_directory(root, signature_file=signature_file, workers=1)

    def test_scans_zip_members_without_extracting_them(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            archive_path = root / "sample.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("nested/eicar.bin", EICAR_TEST_PATTERN)

            result = scan_directory(root, workers=1)

            self.assertEqual(result.archive_members, 1)
            self.assertTrue(
                any(
                    finding.category == "Test antivirus"
                    and finding.path.endswith("!nested/eicar.bin")
                    for finding in result.findings
                )
            )
            self.assertFalse((root / "nested").exists())

    def test_oversized_zip_member_is_reported_as_unscanned(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            with zipfile.ZipFile(root / "large.zip", "w") as archive:
                archive.writestr("large.txt", b"0123456789")

            with patch("scanner.MAX_ARCHIVE_MEMBER_SIZE", 4):
                result = scan_directory(root, workers=1)

            self.assertEqual(result.archive_members, 0)
            warning = next(
                finding
                for finding in result.findings
                if finding.category == "Archive partiellement analysée"
            )
            self.assertEqual(warning.severity, "Information")

    def test_pe_heuristic_requires_valid_header_and_multiple_imports(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            sample = Path(temporary_directory) / "sample.exe"
            data = bytearray(512)
            data[:2] = b"MZ"
            data[0x3C:0x40] = (0x80).to_bytes(4, "little")
            data[0x80:0x84] = b"PE\x00\x00"
            data[0x100:0x100 + len(b"VirtualAllocEx")] = b"VirtualAllocEx"
            data[0x120:0x120 + len(b"WriteProcessMemory")] = b"WriteProcessMemory"
            data[0x150:0x150 + len(b"CreateRemoteThread")] = b"CreateRemoteThread"
            sample.write_bytes(data)

            result = scan_directory(temporary_directory, workers=1)

            self.assertTrue(
                any(
                    finding.category == "Exécutable à vérifier"
                    and finding.severity == "Moyenne"
                    for finding in result.findings
                )
            )

    def test_detects_double_extension_as_a_heuristic(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            Path(temporary_directory, "facture.pdf.exe").write_bytes(b"not-a-pe")

            result = scan_directory(temporary_directory, workers=1)

            self.assertTrue(
                any(
                    finding.category == "Extension dissimulée"
                    and finding.severity == "Élevée"
                    for finding in result.findings
                )
            )

    def test_detects_a_pe_executable_disguised_as_text(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            sample = Path(temporary_directory) / "notes.txt"
            data = bytearray(0x84)
            data[:2] = b"MZ"
            data[0x3C:0x40] = (0x80).to_bytes(4, "little")
            data[0x80:0x84] = b"PE\x00\x00"
            sample.write_bytes(data)

            result = scan_directory(temporary_directory, workers=1)

            self.assertTrue(
                any(
                    finding.category == "Type de fichier incohérent"
                    and finding.severity == "Moyenne"
                    for finding in result.findings
                )
            )


if __name__ == "__main__":
    unittest.main()
