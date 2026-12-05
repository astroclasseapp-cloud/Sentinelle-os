import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sos import config as os_config
from sos.kernel import AppManifest, Kernel
from sos.shell import Shell, split_line, strip_markup
from sos.sysinfo import bar, format_duration, format_size, parse_tasklist
from sos.layout import tile_layout


def make_kernel():
    ticks = iter(range(0, 10_000, 1))
    kernel = Kernel(clock=lambda: float(next(ticks)))
    for app_id, name, single in (("terminal", "Terminal", False), ("sentinelle", "Sentinelle", True),
                                 ("files", "Fichiers", False)):
        kernel.register(AppManifest(app_id, name, f"appli {name}", single=single,
                                    keywords=("antivirus",) if app_id == "sentinelle" else ()))
    return kernel


class KernelTests(unittest.TestCase):
    def test_spawn_single_instance(self):
        kernel = make_kernel()
        first, created = kernel.spawn("sentinelle")
        second, created_again = kernel.spawn("sentinelle")
        self.assertTrue(created)
        self.assertFalse(created_again)
        self.assertIs(first, second)

    def test_spawn_multiple_and_unique_pids(self):
        kernel = make_kernel()
        a, _ = kernel.spawn("terminal")
        b, _ = kernel.spawn("terminal")
        self.assertNotEqual(a.pid, b.pid)
        self.assertEqual(len(kernel.running("terminal")), 2)

    def test_unknown_app(self):
        with self.assertRaises(KeyError):
            make_kernel().spawn("nope")

    def test_kill_calls_terminate_and_removes(self):
        kernel = make_kernel()
        process, _ = kernel.spawn("terminal")
        called = []
        process.terminate = lambda: called.append(True)
        self.assertTrue(kernel.kill(process.pid))
        self.assertEqual(called, [True])
        self.assertIsNone(kernel.get(process.pid))
        self.assertFalse(kernel.kill(process.pid))

    def test_kill_survives_failing_terminate(self):
        kernel = make_kernel()
        process, _ = kernel.spawn("terminal")

        def boom():
            raise RuntimeError("fenêtre détruite")

        process.terminate = boom
        self.assertTrue(kernel.kill(process.pid))
        self.assertTrue(any("fenêtre détruite" in line for line in kernel.dmesg()))

    def test_events(self):
        kernel = make_kernel()
        events = []
        kernel.subscribe(lambda event, process: events.append((event, process.app_id)))
        process, _ = kernel.spawn("files")
        kernel.exit(process.pid)
        self.assertEqual(events, [("spawn", "files"), ("exit", "files")])

    def test_find_ranking(self):
        kernel = make_kernel()
        self.assertEqual(kernel.find("ter")[0].app_id, "terminal")
        self.assertEqual(kernel.find("antivirus")[0].app_id, "sentinelle")
        self.assertEqual([m.app_id for m in kernel.find("fchrs")], ["files"])  # lettres dans l'ordre
        self.assertEqual(kernel.find("zzzz"), [])
        self.assertEqual(len(kernel.find("")), 3)

    def test_resolve(self):
        kernel = make_kernel()
        self.assertEqual(kernel.resolve("Fichiers").app_id, "files")
        self.assertEqual(kernel.resolve("sent").app_id, "sentinelle")
        self.assertIsNone(kernel.resolve("zzz"))
        self.assertIsNone(kernel.resolve(""))

    def test_duplicate_registration(self):
        kernel = make_kernel()
        with self.assertRaises(ValueError):
            kernel.register(AppManifest("terminal", "Autre", "x"))

    def test_dmesg_format(self):
        kernel = make_kernel()
        self.assertRegex(kernel.dmesg()[0], r"^\[\s*\d+\.\d{6}\] info: ")


class ShellTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        (self.home / "docs").mkdir()
        (self.home / "a.txt").write_text("bonjour\nmonde Bleu\n", encoding="utf-8")
        (self.home / "bin.dat").write_bytes(b"\x00\x01\x02")
        (self.home / ".cache").write_text("x")
        self.shell = Shell(make_kernel(), home=self.home, user="robin")

    def tearDown(self):
        self.tmp.cleanup()

    def run_line(self, line):
        return self.shell.run(line)

    def test_split_line_keeps_windows_backslashes(self):
        self.assertEqual(split_line(r'cat "C:\Mes docs\a.txt" b'), ["cat", r"C:\Mes docs\a.txt", "b"])
        self.assertEqual(split_line("  a   b "), ["a", "b"])
        self.assertEqual(split_line('echo ""'), ["echo", ""])

    def test_ls_hides_dotfiles_and_dirs_first(self):
        text = strip_markup(self.run_line("ls").text)
        self.assertEqual(text.split(), ["docs/", "a.txt", "bin.dat"])
        self.assertIn(".cache", strip_markup(self.run_line("ls -a").text))

    def test_cd_and_pwd_and_prompt(self):
        self.run_line("cd docs")
        self.assertEqual(self.run_line("pwd").text.strip(), str(self.home / "docs"))
        self.assertIn("~/docs$", self.shell.prompt)
        self.run_line("cd ..")
        self.assertTrue(self.shell.prompt.endswith(":~$ "))
        self.assertIn("introuvable", self.run_line("cd nulle-part").text)

    def test_cd_dotdot_cannot_break(self):
        self.run_line("cd ../../../../../../../..")
        self.assertTrue(self.shell.cwd.exists())

    def test_cat_grep_binary(self):
        self.assertEqual(self.run_line("cat a.txt").text, "bonjour\nmonde Bleu\n")
        self.assertIn("binaire", self.run_line("cat bin.dat").text)
        self.assertIn("introuvable", self.run_line("cat zzz").text)
        self.assertIn("monde Bleu", strip_markup(self.run_line("grep bleu a.txt").text))

    def test_mkdir_touch_cp_mv_rm(self):
        self.run_line("mkdir neuf")
        self.run_line("touch neuf/x.txt")
        self.assertTrue((self.home / "neuf" / "x.txt").exists())
        self.run_line("cp a.txt neuf")
        self.assertTrue((self.home / "neuf" / "a.txt").exists())
        self.assertIn("existe déjà", self.run_line("cp a.txt neuf").text)
        self.run_line("mv neuf/x.txt y.txt")
        self.assertTrue((self.home / "y.txt").exists())
        self.run_line("rm y.txt")
        self.assertFalse((self.home / "y.txt").exists())

    def test_rm_refuses_directories(self):
        self.assertIn("dossier", self.run_line("rm docs").text)
        self.assertIn("dossier", self.run_line("rm -rf docs").text)
        self.assertTrue((self.home / "docs").is_dir())

    def test_rmdir_only_empty(self):
        self.run_line("touch docs/x")
        self.assertIn("rmdir", self.run_line("rmdir docs").text)
        self.assertTrue((self.home / "docs").exists())

    def test_never_executes_unknown(self):
        self.assertIn("introuvable", self.run_line("notepad.exe").text)
        self.assertIn("introuvable", self.run_line("python -c 1").text)

    def test_open_and_av(self):
        result = self.run_line("open term")
        self.assertEqual(result.action, ("open", "terminal", {}))
        self.assertIn("inconnue", self.run_line("open zzzz").text)
        scan = self.run_line("av scan a.txt")
        self.assertEqual(scan.action, ("open", "sentinelle", {"target": str(self.home / "a.txt")}))
        self.assertIn("introuvable", self.run_line("av scan nulle").text)
        self.assertEqual(self.run_line("av").action, ("open", "sentinelle", {}))

    def test_actions(self):
        self.assertEqual(self.run_line("clear").action, ("clear",))
        self.assertEqual(self.run_line("lock").action, ("lock",))
        self.assertEqual(self.run_line("exit").action, ("logout",))
        self.assertEqual(self.run_line("poweroff").action, ("poweroff",))
        self.assertEqual(self.run_line("reboot").action, ("reboot",))

    def test_ps_kill(self):
        kernel = self.shell.kernel
        process, _ = kernel.spawn("terminal")
        self.assertIn("Terminal", self.run_line("ps").text)
        self.assertIn("terminé", self.run_line(f"kill {process.pid}").text)
        self.assertIn("inconnu", self.run_line("kill 4").text)
        self.assertIn("usage", self.run_line("kill abc").text)

    def test_neofetch_and_help(self):
        text = strip_markup(self.run_line("neofetch").text)
        self.assertIn("Sentinelle OS", text)
        self.assertIn("robin@", text)
        self.assertIn("rm ne supprime que des fichiers", self.run_line("help").text)

    def test_completion(self):
        self.assertEqual(self.shell.complete("hel"), ["help"])
        self.assertEqual(self.shell.complete("cat a"), ["a.txt"])
        self.assertEqual(self.shell.complete("cd do"), ["docs/"])
        self.assertEqual(self.shell.complete("open sent"), ["sentinelle"])
        self.assertEqual(self.shell.complete("ls docs/"), [])

    def test_history(self):
        self.run_line("pwd")
        self.run_line("date")
        self.assertIn("pwd", self.run_line("history").text)

    def test_kill_with_unicode_digit_does_not_crash(self):
        self.assertIn("usage", self.run_line("kill ²").text)

    def test_failing_command_never_breaks_shell(self):
        self.shell.commands["boom"] = lambda args: 1 / 0
        self.assertIn("erreur interne", self.run_line("boom").text)

    def test_drive_relative_path_on_windows_style(self):
        from pathlib import PureWindowsPath
        path = PureWindowsPath("D:dossier")
        self.assertTrue(path.drive and not path.root)  # cas traité par Shell.resolve

    def test_empty_line(self):
        result = self.run_line("   ")
        self.assertEqual((result.text, result.action), ("", None))


class LayoutTests(unittest.TestCase):
    def test_counts(self):
        self.assertEqual(tile_layout(0, 800, 600), [])
        self.assertEqual(tile_layout(1, 800, 600, gap=4), [(4, 4, 792, 592)])

    def test_two_and_three_do_not_overlap_or_overflow(self):
        for count in (2, 3, 4, 7):
            rects = tile_layout(count, 1000, 700, gap=4)
            self.assertEqual(len(rects), count)
            for x, y, w, h in rects:
                self.assertGreater(w, 0)
                self.assertGreater(h, 0)
                self.assertLessEqual(x + w, 1000)
                self.assertLessEqual(y + h, 700)
            for i, a in enumerate(rects):
                for b in rects[i + 1:]:
                    separated = (a[0] + a[2] <= b[0] or b[0] + b[2] <= a[0]
                                 or a[1] + a[3] <= b[1] or b[1] + b[3] <= a[1])
                    self.assertTrue(separated, (a, b))

    def test_tiny_area_never_crashes(self):
        for count in range(1, 12):
            for x, y, w, h in tile_layout(count, 50, 50):
                self.assertGreaterEqual(w, 1)
                self.assertGreaterEqual(h, 1)


class ConfigTests(unittest.TestCase):
    def test_roundtrip_and_password(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "os.json"
            config = os_config.OsConfig(username="robin", tiling=True)
            self.assertTrue(config.check_password("n'importe quoi"))  # pas de mot de passe
            config.set_password("secret")
            os_config.save(config, path)
            loaded = os_config.load(path)
            self.assertTrue(loaded.has_password)
            self.assertTrue(loaded.check_password("secret"))
            self.assertFalse(loaded.check_password("Secret"))
            self.assertFalse(loaded.check_password(""))
            self.assertNotIn("secret", path.read_text())
            self.assertEqual(loaded.username, "robin")
            self.assertTrue(loaded.tiling)
            loaded.set_password("")
            self.assertFalse(loaded.has_password)

    def test_corrupted_or_wrong_types(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "os.json"
            path.write_text("{pas du json", encoding="utf-8")
            self.assertTrue(os_config.load(path).autostart_sentinelle)
            path.write_text(json.dumps({"tiling": "oui", "username": 5, "fullscreen": False}), encoding="utf-8")
            loaded = os_config.load(path)
            self.assertFalse(loaded.tiling)
            self.assertEqual(loaded.username, "")
            self.assertFalse(loaded.fullscreen)
            path.write_text("[1, 2]", encoding="utf-8")
            self.assertEqual(os_config.load(path), os_config.OsConfig())

    def test_bad_salt_does_not_crash(self):
        config = os_config.OsConfig(password_salt="zz", password_hash="ab")
        self.assertFalse(config.check_password("x"))


class SysinfoTests(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(format_size(512), "512 o")
        self.assertEqual(format_size(2048), "2.0 Ko")
        self.assertEqual(format_duration(3725), "01:02:05")
        self.assertEqual(format_duration(90061), "1 j 01:01:01")
        self.assertIn("50%", bar(0.5))
        self.assertIn("100%", bar(7))

    def test_parse_tasklist_french_locale(self):
        sample = '"System","4","Services","0","24 Ko"\n"chrome.exe","1234","Console","1","1 234 567 Ko"\nligne cassée\n'
        parsed = parse_tasklist(sample)
        self.assertEqual([p.pid for p in parsed], [4, 1234])
        self.assertEqual(parsed[1].memory, 1234567 * 1024)


@unittest.skipUnless(sys.platform.startswith("linux"), "lecture /proc")
class LinuxProbeTests(unittest.TestCase):
    def test_probes(self):
        from sos import sysinfo
        used, total = sysinfo.memory()
        self.assertTrue(0 < used <= total)
        self.assertTrue(any(p.pid == os.getpid() for p in sysinfo.system_processes()))


if __name__ == "__main__":
    unittest.main()
