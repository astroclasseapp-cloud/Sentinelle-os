import tempfile
import unittest
from pathlib import Path

from history import ScanHistory
from scanner import scan_directory


class ScanHistoryTests(unittest.TestCase):
    def test_records_and_returns_scan_summaries(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "sample.txt").write_text("hello", encoding="utf-8")
            result = scan_directory(root, workers=1)
            history = ScanHistory(root / "state" / "history.sqlite3")

            history.record(result)
            entries = history.recent()

            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].root, str(root.resolve()))
            self.assertEqual(entries[0].files_scanned, 1)
            self.assertEqual(entries[0].findings, 0)

    def test_rejects_non_positive_history_limit(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            history = ScanHistory(Path(temporary_directory) / "history.sqlite3")

            with self.assertRaises(ValueError):
                history.recent(0)


if __name__ == "__main__":
    unittest.main()
