import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sectools import codeaudit, ctf, deception, eventlog, inspector, integrity, netscan, passwords
from notify_policy import NotificationPolicy
from autopilot import Entry


class NetScanTests(unittest.TestCase):
    def test_refuses_public_addresses(self):
        for spec in ("8.8.8.8", "1.1.1.0/24", "example.com", "0.0.0.0/0", "10.0.0.0/8"):
            with self.assertRaises(netscan.ScopeError, msg=spec):
                netscan.parse_targets(spec)

    def test_accepts_private_and_caps(self):
        self.assertEqual(netscan.parse_targets("127.0.0.1"), ["127.0.0.1"])
        self.assertEqual(len(netscan.parse_targets("192.168.1.0/24")), 254)

    def test_scope_is_strict_whitelist(self):
        for spec in ("2002:808:808::1", "2001::1", "0.0.0.0", "255.255.255.255", "192.0.2.1", "::1", "10.0.0.1-300"):
            with self.assertRaises(netscan.ScopeError, msg=spec):
                netscan.parse_targets(spec)
        with self.assertRaises(netscan.ScopeError):
            netscan.scan(["8.8.8.8"], [80])

    def test_huge_port_range_is_rejected_fast(self):
        with self.assertRaises(netscan.ScopeError):
            netscan.parse_ports("1-300000000")

    def test_ports_parse(self):
        self.assertEqual(netscan.parse_ports("22, 80-82"), [22, 80, 81, 82])
        with self.assertRaises(ValueError):
            netscan.parse_ports("0")
        with self.assertRaises(ValueError):
            netscan.parse_ports("1-5000")

    def test_finds_open_local_port(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            result = netscan.scan(["127.0.0.1"], [port])
        finally:
            server.close()
        self.assertEqual([p for p, _ in result["127.0.0.1"]], [port])


class IntegrityTests(unittest.TestCase):
    def test_detects_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a.txt").write_text("a")
            (root / "b.txt").write_text("b")
            before = integrity.snapshot(root)
            (root / "a.txt").write_text("changed")
            (root / "b.txt").unlink()
            (root / "c.txt").write_text("c")
            changes = integrity.compare(before, integrity.snapshot(root))
            self.assertEqual(changes, {"ajoutés": ["c.txt"], "supprimés": ["b.txt"], "modifiés": ["a.txt"]})
            target = root.parent / "ref-test.json"
            integrity.save(before, target)
            self.assertEqual(integrity.load(target), before)
            target.unlink()


class PasswordTests(unittest.TestCase):
    def test_ratings_and_reuse(self):
        rows = passwords.audit(["password", "password", "Tr0ub4dor&3", "correct-horse-battery-staple-92"])
        self.assertEqual(rows[0]["niveau"], "très faible")
        self.assertTrue(rows[0]["reutilise"] and rows[1]["reutilise"])
        self.assertFalse(rows[3]["reutilise"])
        self.assertIn(rows[3]["niveau"], ("bon", "excellent"))

    def test_generate(self):
        value = passwords.generate(24)
        self.assertEqual(len(value), 24)
        self.assertNotEqual(value, passwords.generate(24))
        self.assertGreaterEqual(len(passwords.passphrase(5).split("-")), 5)


class InspectorTests(unittest.TestCase):
    def test_entropy_and_identify(self):
        self.assertEqual(inspector.entropy(b"aaaa"), 0.0)
        self.assertGreater(inspector.entropy(os.urandom(65536)), 7.9)
        self.assertTrue(inspector.identify(b"MZ\x90\x00").startswith("exécutable"))

    def test_disguised_executable(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "facture.pdf"
            path.write_bytes(b"MZ" + b"\x00" * 200)
            report = inspector.inspect(path)
            self.assertTrue(any("déguisé" in note for note in report["remarques"]))


class CodeAuditTests(unittest.TestCase):
    def test_finds_classic_flaws(self):
        code = ('import os, pickle, hashlib\n'
                'password = "hunter2hunter2"\n'
                'os.system("ls " + user)\n'
                'data = pickle.loads(blob)\n'
                'h = hashlib.md5(x)\n'
                'eval(text)\n'
                'cur.execute("SELECT * FROM t WHERE a=" + a)\n')
        rules = " | ".join(i.rule.lower() for i in codeaudit.audit_text(code, "x.py"))
        for word in ("eval", "pickle", "md5"):
            self.assertIn(word, rules)
        self.assertGreaterEqual(len(codeaudit.audit_text(code, "x.py")), 5)

    def test_clean_code(self):
        self.assertEqual(codeaudit.audit_text("def add(a, b):\n    return a + b\n", "ok.py"), [])


class CtfTests(unittest.TestCase):
    def test_every_challenge_solvable_and_seeded(self):
        challenges = ctf.make_challenges(7)
        self.assertEqual([c.id for c in challenges], [c.id for c in ctf.make_challenges(7)])
        for challenge in challenges:
            self.assertTrue(ctf.check(challenge, challenge.flag))
            self.assertFalse(ctf.check(challenge, "nope"))


class EventLogTests(unittest.TestCase):
    def test_bruteforce_burst(self):
        events = "".join(
            f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID>"
            f"<TimeCreated SystemTime='2026-01-01T10:00:{i:02d}.000Z'/><Computer>PC</Computer></System>"
            f"<EventData><Data Name='IpAddress'>10.0.0.9</Data><Data Name='TargetUserName'>admin</Data></EventData></Event>"
            for i in range(12))
        parsed = eventlog.parse_events(f"<Events>{events}</Events>")
        self.assertEqual(len(parsed), 12)
        self.assertTrue(eventlog.analyze(parsed))

    def test_refuses_unknown_log_name(self):
        with self.assertRaises(ValueError):
            eventlog.fetch("../../etc")


class DeceptionTests(unittest.TestCase):
    def test_chain_detects_tampering(self):
        with tempfile.TemporaryDirectory() as folder:
            log = deception.EvidenceLog(Path(folder) / "e.jsonl")
            for i in range(4):
                log.append("sonde", f"10.0.0.{i}", "x")
            self.assertEqual(log.verify(), (True, None))
            lines = log.path.read_text().splitlines()
            record = json.loads(lines[1])
            record["source"] = "1.2.3.4"
            lines[1] = json.dumps(record)
            log.path.write_text("\n".join(lines) + "\n")
            intact, _bad = deception.EvidenceLog(log.path).verify()
            self.assertFalse(intact)

    def test_never_blocks_loopback_or_public_dns_by_default(self):
        self.assertFalse(deception.is_blockable("127.0.0.1"))
        self.assertFalse(deception.is_blockable("192.168.1.5"))
        self.assertTrue(deception.is_blockable("93.184.216.34"))
        self.assertFalse(deception.is_blockable("not-an-ip; rm -rf"))

    def test_sanitize_neutralises_control_bytes(self):
        self.assertNotIn("\x1b", deception.sanitize(b"\x1b[31mGET /\r\n\x00"))

    def test_end_to_end_honeytoken_and_tarpit_decoy(self):
        with tempfile.TemporaryDirectory() as folder:
            log = deception.EvidenceLog(Path(folder) / "e.jsonl")
            decoys = deception.DecoyFiles(Path(folder) / "appats")
            decoys.create()
            token = next(iter(decoys.tokens))
            notices, blocked = [], []
            manager = deception.DeceptionManager(
                log, decoys, auto_block=True, block_private=True,
                blocker=blocked.append, notify=lambda *a: notices.append(a))
            ports = manager.start({"http": 0}, bind="127.0.0.1")
            try:
                with socket.create_connection(("127.0.0.1", ports["http"]), timeout=3) as c:
                    c.sendall(f"POST /login HTTP/1.0\r\n\r\nuser=a&key={token}".encode())
                    c.settimeout(3)
                    try:
                        c.recv(500)
                    except OSError:
                        pass
                for _ in range(40):
                    if any("jeton" in n[2] or "Piège" in n[1] for n in notices):
                        break
                    import time; time.sleep(0.05)
            finally:
                manager.stop()
            kinds = [e["kind"] for e in log.entries()]
            self.assertIn("jeton d'appât utilisé", kinds)
            self.assertEqual(blocked, [])  # loopback : jamais bloqué, même avec block_private
            self.assertTrue(log.verify()[0])


class DecoyRobustnessTests(unittest.TestCase):
    def test_http_body_in_second_segment_still_matches_token(self):
        import time
        with tempfile.TemporaryDirectory() as folder:
            log = deception.EvidenceLog(Path(folder) / "e.jsonl")
            decoys = deception.DecoyFiles(Path(folder) / "a")
            decoys.create()
            token = next(iter(decoys.tokens))
            manager = deception.DeceptionManager(log, decoys, auto_block=False)
            ports = manager.start({"http": 0}, bind="127.0.0.1")
            try:
                with socket.create_connection(("127.0.0.1", ports["http"]), timeout=3) as c:
                    body = f"key={token}"
                    c.sendall(f"POST /l HTTP/1.0\r\nContent-Length: {len(body)}\r\n\r\n".encode())
                    time.sleep(0.3)
                    c.sendall(body.encode())
                    c.settimeout(3)
                    try:
                        c.recv(100)
                    except OSError:
                        pass
                time.sleep(0.3)
            finally:
                manager.stop()
            self.assertIn("jeton d'appât utilisé", [e["kind"] for e in log.entries()])

    def test_partial_start_leaves_no_open_port(self):
        busy = socket.socket()
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        with tempfile.TemporaryDirectory() as folder:
            manager = deception.DeceptionManager(deception.EvidenceLog(Path(folder) / "e.jsonl"), None, auto_block=False)
            with self.assertRaises(OSError):
                manager.start({"http": 0, "ftp": busy.getsockname()[1]}, bind="127.0.0.1")
            self.assertEqual(manager.servers, [])
        busy.close()

    def test_block_attempted_once_per_address(self):
        calls = []
        with tempfile.TemporaryDirectory() as folder:
            manager = deception.DeceptionManager(deception.EvidenceLog(Path(folder) / "e.jsonl"), None,
                                                 auto_block=True, blocker=calls.append)
            hit = deception.Hit("t", "93.184.216.34", 22, "ssh", "x", None)
            for _ in range(5):
                manager.handle_hit(hit)
            self.assertEqual(calls, ["93.184.216.34"])


class EventTimestampTests(unittest.TestCase):
    def test_zero_ending_timestamp(self):
        xml = ("<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID>"
               "<TimeCreated SystemTime='2026-01-01T10:00:00.0000000Z'/><Computer>PC</Computer></System></Event></Events>")
        self.assertEqual(eventlog.parse_events(xml)[0].time.year, 2026)


class NotificationPolicyTests(unittest.TestCase):
    def entry(self, kind, action, target="x", detail=""):
        return Entry(0.0, kind, action, target, detail)

    def test_filters_and_dedupes(self):
        clock = [1000.0]
        policy = NotificationPolicy(clock=lambda: clock[0]) if "clock" in NotificationPolicy.__init__.__code__.co_varnames else NotificationPolicy()
        self.assertIsNone(policy.consider(self.entry("debug", "analyse")))
        first = policy.consider(self.entry("action", "quarantaine", "evil.exe"))
        self.assertIsNotNone(first)
        self.assertIsNone(policy.consider(self.entry("action", "quarantaine", "evil.exe")))


if __name__ == "__main__":
    unittest.main()
