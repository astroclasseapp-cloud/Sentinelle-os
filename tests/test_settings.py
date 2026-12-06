"""Tests de la logique pure des Paramètres (analyse de commandes, validations, pare-feu)."""

import tempfile
import unittest
from pathlib import Path

from winos.apps import settings as st

XRANDR = """Screen 0: minimum 320 x 200, current 1280 x 800, maximum 16384 x 16384
Virtual-1 connected primary 1280x800+0+0 0mm x 0mm
   1280x800      60.00*+
   1920x1080     60.00
   1280x800      59.00
HDMI-2 disconnected
   640x480       60.00
"""


class PureTests(unittest.TestCase):
    def test_xrandr(self) -> None:
        output, modes = st.parse_xrandr_modes(XRANDR)
        self.assertEqual(output, "Virtual-1")
        self.assertEqual(modes, ["1280x800", "1920x1080"])

    def test_ip_brief(self) -> None:
        rows = st.parse_ip_brief("lo UNKNOWN 127.0.0.1/8 ::1/128\neth0 UP 10.0.2.15/24\n")
        self.assertEqual(rows[1], ("eth0", "UP", "10.0.2.15/24"))

    def test_bluetooth(self) -> None:
        text = "Device AA:BB:CC:DD:EE:FF Casque Sony\nDevice 11:22:33:44:55:66 Souris\nbruit"
        self.assertEqual(st.parse_bluetooth_devices(text)[0], ("AA:BB:CC:DD:EE:FF", "Casque Sony"))
        self.assertEqual(len(st.parse_bluetooth_devices(text)), 2)

    def test_timezone_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Europe").mkdir()
            (root / "Europe" / "Paris").write_text("x")
            self.assertTrue(st.valid_timezone("Europe/Paris", root))
            for bad in ("", "../etc/passwd", "/etc/passwd", "Europe/../../x", "Europe/Nope", "Europe"):
                self.assertFalse(st.valid_timezone(bad, root), bad)
            self.assertEqual(st.list_timezones(root), ["Europe/Paris"])

    def test_hostname_and_dns(self) -> None:
        self.assertTrue(st.valid_hostname("sentinelle-2"))
        for bad in ("", "-x", "x-", "a b", "a;b", "é", "x" * 64):
            self.assertFalse(st.valid_hostname(bad), bad)
        self.assertEqual(st.valid_dns("1.1.1.1, 9.9.9.9"), ["1.1.1.1", "9.9.9.9"])
        self.assertEqual(st.valid_dns("1.1.1.1, pas-une-ip"), [])
        self.assertEqual(st.valid_dns("1.1.1.1;rm -rf"), [])

    def test_firewall_ruleset(self) -> None:
        rules = st.firewall_ruleset()
        self.assertIn("policy drop", rules)
        self.assertIn("ct state established,related accept", rules)
        self.assertNotIn("icmp type echo-request", st.firewall_ruleset(allow_ping=False))


if __name__ == "__main__":
    unittest.main()
