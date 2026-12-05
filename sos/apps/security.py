"""Les outils de cybersécurité de Sentinelle OS (fenêtres). La logique est dans sectools/."""

from __future__ import annotations

import os
import queue
import socket
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox

from scan_cache import default_data_directory
from sectools import (codeaudit, ctf, deception, eventlog, inspector, integrity, netscan,
                      passwords)

from ..context import AppContext
from ..sysinfo import format_size
from ..theme import ACCENT, ALT, BG, MONO, TEXT
from .toolkit import ToolFrame

IS_WINDOWS = sys.platform == "win32"


def data_dir(name: str) -> Path:
    folder = default_data_directory() / name
    folder.mkdir(parents=True, exist_ok=True)
    return folder


# --------------------------------------------------------------------------- 1. réseau local
def guess_local_network() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("10.255.255.255", 1))  # UDP : aucun paquet n'est envoyé
            address = probe.getsockname()[0]
        return ".".join(address.split(".")[:3]) + ".0/24"
    except OSError:
        return "192.168.1.0/24"


class NetScanApp(ToolFrame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, ctx, "Scanner réseau", "réseau local uniquement")
        self.target = self.entry("Cible", guess_local_network())
        self.ports = self.entry("Ports", "courants")
        self.note("Scanne TON réseau (192.168.x.x, 10.x.x.x…). Les adresses publiques sont refusées. "
                  "Ne scanne que les réseaux dont tu es responsable.")
        self.go = self.button("Scanner", self.start, primary=True)
        self.button("Annuler", self.cancel)

    def start(self) -> None:
        try:
            hosts = netscan.parse_targets(self.target.get())
            ports = netscan.parse_ports(self.ports.get())
        except netscan.ScopeError as error:
            self.clear()
            self.write(f"Refusé : {error}\n", "bad")
            return
        self.clear()
        self.write(f"{len(hosts)} hôte(s) × {len(ports)} port(s)…\n", "dim")
        started = time.time()

        def work():
            return netscan.scan(hosts, ports, progress=lambda d, t: setattr(self, "progress_text", f"{d}/{t} sondes"),
                                cancel=self.cancel_event.is_set)

        def done(result: dict) -> None:
            self.clear()
            self.write(f"{len(result)} hôte(s) avec des ports ouverts ({time.time() - started:.1f} s)\n\n", "h")
            for host, items in result.items():
                self.write(f"{host}\n", "h")
                for port, banner in items:
                    risk = netscan.advice(port)
                    self.write(f"   {port:<6}", "warn" if risk else "ok")
                    self.write(f"{banner or 'ouvert'}" + (f"   ← {risk}" if risk else "") + "\n")
            if not result:
                self.write("Aucun port ouvert trouvé.\n", "ok")
            self.status.set("terminé")

        self.run_async(work, done, "analyse…")


# --------------------------------------------------------------------------- 2. intégrité
class IntegrityApp(ToolFrame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, ctx, "Intégrité", "empreintes SHA-256")
        self.folder = self.entry("Dossier", str(Path.home() / "Documents"), browse="dir")
        self.note("« Créer la référence » mémorise l'état du dossier. « Vérifier » montre ce qui a été ajouté, supprimé ou modifié depuis.")
        self.button("Créer la référence", self.create, primary=True)
        self.button("Vérifier", self.verify)

    def reference_path(self) -> Path:
        import hashlib
        key = hashlib.sha256(os.path.abspath(self.folder.get()).lower().encode()).hexdigest()[:16]
        return data_dir("integrite") / f"{key}.json"

    def create(self) -> None:
        folder = self.folder.get()
        if not os.path.isdir(folder):
            self.clear(); self.write("Dossier introuvable.\n", "bad"); return
        self.clear()

        def done(manifest: dict) -> None:
            integrity.save(manifest, self.reference_path())
            self.write(f"Référence créée : {len(manifest)} fichier(s).\n", "ok")
            self.status.set("référence enregistrée")

        self.run_async(lambda: integrity.snapshot(folder, cancel=self.cancel_event.is_set), done, "calcul des empreintes…")

    def verify(self) -> None:
        folder = self.folder.get()
        try:
            before = integrity.load(self.reference_path())
        except (OSError, ValueError):
            self.clear(); self.write("Pas de référence pour ce dossier : crée-la d'abord.\n", "warn"); return
        self.clear()

        def done(after: dict) -> None:
            changes = integrity.compare(before, after)
            total = sum(len(v) for v in changes.values())
            self.write("Aucun changement : tout est identique.\n" if not total else f"{total} changement(s)\n", "ok" if not total else "bad")
            for label, names in changes.items():
                if names:
                    self.write(f"\n{label} ({len(names)})\n", "h")
                    for name in names[:200]:
                        self.write(f"   {name}\n")
            self.status.set("vérification terminée")

        self.run_async(lambda: integrity.snapshot(folder, cancel=self.cancel_event.is_set), done, "vérification…")


# --------------------------------------------------------------------------- 3. inspecteur
class InspectorApp(ToolFrame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, ctx, "Inspecteur", "analyse statique : rien n'est exécuté")
        self.path = self.entry("Fichier", ctx.extra.get("path", ""), browse="file")
        self.button("Inspecter", self.inspect, primary=True)
        self.button("Analyser avec Sentinelle", lambda: ctx.desktop.launch("sentinelle", target=self.path.get()) if self.path.get() else None)
        if ctx.extra.get("path"):
            self.after(100, self.inspect)

    def handle_request(self, extra: dict) -> None:
        if extra.get("path"):
            self.path.set(extra["path"]); self.inspect()

    def inspect(self) -> None:
        target = self.path.get().strip().strip('"')
        if not os.path.isfile(target):
            self.clear(); self.write("Fichier introuvable.\n", "bad"); return
        self.clear()

        def done(report: dict) -> None:
            self.write(f"{report['chemin']}\n", "h")
            self.write(f"type : {report['type']}   taille : {format_size(report['taille'])}   entropie : {report['entropie']}/8"
                       + ("   (lecture partielle)" if report["tronque"] else "") + "\n")
            pe = report["pe"]
            if pe and pe.get("valide"):
                self.write(f"\nPE : {pe['machine']}, {pe['sections']} section(s), "
                           f"{'DLL' if pe['dll'] else 'exécutable'}, signature {'présente' if pe['signature_presente'] else 'absente'}\n", "h")
                for section in pe["sections_detail"]:
                    flags = ("X" if section["executable"] else "-") + ("W" if section["ecriture"] else "-")
                    self.write(f"   {section['nom']:<9} {format_size(section['taille']):>9}  entropie {section['entropie']:<5} {flags}\n",
                               "warn" if section["entropie"] > 7.2 else "")
            if report["remarques"]:
                self.write("\nPoints d'attention\n", "h")
                for note in report["remarques"]:
                    self.write(f"   ! {note}\n", "warn")
            if report["imports_suspects"]:
                self.write("\nFonctions sensibles présentes\n", "h")
                for item in report["imports_suspects"]:
                    self.write(f"   {item}\n", "warn")
            if report["chaines"]:
                self.write("\nChaînes intéressantes\n", "h")
                for label, value in report["chaines"]:
                    self.write(f"   {label:<20} {value}\n")
            if not (report["remarques"] or report["imports_suspects"]):
                self.write("\nRien de particulier à signaler dans cette analyse statique (ce n'est pas un verdict).\n", "ok")
            self.status.set("terminé")

        self.run_async(lambda: inspector.inspect(target), done, "inspection…")


# --------------------------------------------------------------------------- 4. journaux
class LogsApp(ToolFrame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, ctx, "Journaux", "journaux d'évènements Windows" if IS_WINDOWS else "journal système (ssh, sudo, comptes)")
        self.log_name = self.entry("Journal", "Security" if IS_WINDOWS else "journald", width=20)
        self.xml = self.entry("ou export XML", "", browse="file")
        self.note("Repère : rafales d'échecs de connexion (force brute), comptes créés" + (
            ", journal effacé, services et tâches suspects. Le journal « Security » demande les droits administrateur." if IS_WINDOWS
            else ". Sous Linux, lit journald (ssh, sudo, useradd) : lance en root pour tout voir."))
        self.button("Analyser", self.analyze, primary=True)

    def analyze(self) -> None:
        self.clear()
        source = self.xml.get().strip().strip('"')

        def work():
            text = Path(source).read_text(encoding="utf-8", errors="replace") if source else (
                eventlog.fetch(self.log_name.get().strip() or "Security") if IS_WINDOWS else eventlog.fetch_journal())
            return eventlog.parse_events(text) if (IS_WINDOWS or text.lstrip().startswith("<")) else eventlog.parse_journal(text)

        def done(events: list) -> None:
            alerts = eventlog.analyze(events)
            self.write(f"{len(events)} évènement(s) lu(s), {len(alerts)} alerte(s)\n\n", "h")
            colors = {"critique": "bad", "haute": "bad", "moyenne": "warn"}
            for alert in alerts:
                self.write(f"[{alert.severity.upper()}] {alert.title}\n", colors.get(alert.severity, ""))
                self.write(f"    {alert.detail}\n")
            if not alerts:
                self.write("Rien d'anormal dans cet échantillon.\n", "ok")
            self.write("\nRépartition\n", "h")
            for label, count in eventlog.summary(events):
                self.write(f"   {count:>5}  {label}\n")
            self.status.set("terminé")

        self.run_async(work, done, "lecture du journal…")


# --------------------------------------------------------------------------- 5. mots de passe
class PasswordsApp(ToolFrame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, ctx, "Mots de passe", "hors ligne : rien n'est envoyé ni testé sur un compte")
        self.note("Colle des mots de passe à évaluer (un par ligne) : tu verras leur force, leurs motifs faibles et ceux utilisés plusieurs fois. "
                  "N'évalue que les tiens.")
        self.box = tk.Text(self.form, height=4, bg=ALT, fg=TEXT, insertbackground=ACCENT, relief="flat", font=(MONO, 10))
        self.box.pack(fill="x")
        self.length = self.entry("Longueur générée", "20", width=6)
        self.button("Évaluer", self.evaluate, primary=True)
        self.button("Générer un mot de passe", lambda: self.show_generated(passwords.generate(self._length())))
        self.button("Générer une phrase", lambda: self.show_generated(passwords.passphrase()))

    def _length(self) -> int:
        try:
            return int(self.length.get())
        except ValueError:
            return 20

    def show_generated(self, value: str) -> None:
        self.clear()
        self.write("Généré localement (aléa cryptographique) :\n\n", "h")
        self.write(f"   {value}\n\n", "ok")
        label, bits = passwords.rate(value)
        self.write(f"force : {label} (~{bits:.0f} bits)\n")
        self.write("Enregistre-le dans un gestionnaire de mots de passe ; ne le réutilise nulle part.\n", "dim")

    def evaluate(self) -> None:
        lines = [line for line in self.box.get("1.0", "end").splitlines() if line.strip()]
        self.clear()
        if not lines:
            self.write("Rien à évaluer.\n", "warn"); return
        colors = {"très faible": "bad", "faible": "bad", "moyen": "warn", "bon": "ok", "excellent": "ok"}
        for row in passwords.audit(lines[:200]):
            self.write(f"#{row['n']}  {row['niveau']}", colors[row["niveau"]])
            self.write(f"  — {row['longueur']} caractères, ~{row['bits']} bits, cassé hors ligne en : {row['temps']}\n")
            if row["reutilise"]:
                self.write("     ! réutilisé : un seul vol et tous tes comptes tombent\n", "bad")
            for problem in row["problemes"]:
                self.write(f"     - {problem}\n", "warn")
        self.write("\nEstimation prudente (attaque hors ligne rapide). Le plus important : long, unique, et un gestionnaire de mots de passe.\n", "dim")
        self.status.set("évalué localement")


# --------------------------------------------------------------------------- 6. CTF
class CtfApp(ToolFrame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, ctx, "Labo CTF", "entraînement local")
        self.seed = int(time.time()) % 100000
        self.challenges = ctf.make_challenges(self.seed)
        self.solved: set[str] = set()
        self.current = 0
        self.answer = self.entry("Ta réponse", width=40)
        self.button("Vérifier", self.verify, primary=True)
        self.button("Indice", self.hint)
        self.button("Suivant", lambda: self.show((self.current + 1) % len(self.challenges)))
        self.button("Précédent", lambda: self.show((self.current - 1) % len(self.challenges)))
        self.show(0)

    def show(self, index: int) -> None:
        self.current = index
        challenge = self.challenges[index]
        self.clear()
        self.write(f"Défi {index + 1}/{len(self.challenges)} — {challenge.title}  (niveau {challenge.level})"
                   + ("   ✔ résolu\n\n" if challenge.id in self.solved else "\n\n"), "h")
        self.write(challenge.prompt + "\n\n")
        self.status.set(f"{len(self.solved)}/{len(self.challenges)} résolus")
        self.answer.set("")

    def hint(self) -> None:
        self.write("\nIndice : " + self.challenges[self.current].hint + "\n", "warn")

    def verify(self) -> None:
        challenge = self.challenges[self.current]
        if ctf.check(challenge, self.answer.get()):
            self.solved.add(challenge.id)
            self.write("\nBravo ! ", "ok")
            self.write(challenge.lesson + "\n", "ok")
            self.status.set(f"{len(self.solved)}/{len(self.challenges)} résolus")
        else:
            self.write("\nPas encore. Essaie un indice.\n", "bad")


# --------------------------------------------------------------------------- 7. audit de code
class CodeAuditApp(ToolFrame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, ctx, "Audit de code", "analyse statique de TON code")
        self.path = self.entry("Dossier ou fichier", ctx.extra.get("path", ""), browse="dir")
        self.note("Cherche dans ton propre code : secrets en dur, injections SQL, commandes dangereuses, crypto faible, désérialisation, XSS… "
                  "Il lit le code, il n'exécute rien et n'attaque personne. Les signalements sont à vérifier (faux positifs possibles).")
        self.button("Auditer", self.audit, primary=True)
        self.button("Enregistrer le rapport", self.save_report)
        self.report_text = ""

    def audit(self) -> None:
        target = self.path.get().strip().strip('"')
        if not os.path.exists(target):
            self.clear(); self.write("Chemin introuvable.\n", "bad"); return
        self.clear()

        def done(result) -> None:
            issues, scanned = result
            self.report_text = codeaudit.report(issues, scanned)
            colors = {"critique": "bad", "haute": "bad", "moyenne": "warn", "basse": "dim"}
            counts = {level: sum(1 for i in issues if i.severity == level) for level in colors}
            self.write(f"{scanned} fichier(s) analysé(s) — critique {counts['critique']} · haute {counts['haute']} · "
                       f"moyenne {counts['moyenne']} · basse {counts['basse']}\n\n", "h")
            for issue in issues[:400]:
                self.write(f"[{issue.severity.upper()}] {issue.rule}", colors[issue.severity])
                self.write(f"  {issue.path}:{issue.line}\n    {issue.snippet}\n    → {issue.advice}\n")
            if not issues:
                self.write("Aucun motif risqué connu trouvé (cela ne prouve pas que le code est sûr).\n", "ok")
            self.status.set("audit terminé")

        self.run_async(lambda: codeaudit.audit_path(target), done, "audit…")

    def save_report(self) -> None:
        if not self.report_text:
            return
        chosen = filedialog.asksaveasfilename(parent=self, defaultextension=".txt", initialfile="audit-code.txt")
        if chosen:
            Path(chosen).write_text(self.report_text, encoding="utf-8")
            self.status.set(f"rapport enregistré : {chosen}")


# --------------------------------------------------------------------------- 8. connexions + pare-feu
class ConnectionsApp(ToolFrame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, ctx, "Connexions", "connexions TCP établies + pare-feu" + ("" if IS_WINDOWS else " (nftables)"))
        self.pid = self.entry("PID à bloquer", width=10)
        self.button("Actualiser", self.refresh, primary=True)
        self.button("Bloquer le programme (pare-feu)", self.block)
        self.button("Programmes bloqués", self.show_blocked)
        self.button("Tout débloquer", self.unblock_all)
        self.after(200, self.refresh)

    def refresh(self) -> None:
        self.clear()

        def work():
            import analysis_tools
            from linuxsys import default_backend
            connections = analysis_tools.established_connections()
            names = {p.pid: p for p in default_backend().processes()}
            return connections, names

        def done(result) -> None:
            connections, names = result
            self.write(f"{sum(len(v) for v in connections.values())} connexion(s), {len(connections)} programme(s)\n\n", "h")
            for pid, remotes in sorted(connections.items(), key=lambda kv: -len(kv[1])):
                process = names.get(pid)
                self.write(f"{pid:<7}{process.name if process else '?':<26}", "h")
                self.write(f"{len(remotes)} connexion(s) : {', '.join(remotes[:3])}{' …' if len(remotes) > 3 else ''}\n")
            self.status.set("actualisé")

        self.run_async(work, done, "lecture des connexions…")

    def block(self) -> None:
        if not self.pid.get().strip().isdigit():
            return
        pid = int(self.pid.get())

        def work() -> str:
            import analysis_tools
            from linuxsys import default_backend
            info = next((p for p in default_backend().detailed_processes([pid]) if p.pid == pid), None)
            if info is None or not info.image:
                raise OSError("programme introuvable")
            return analysis_tools.block_program(info.image)

        self.run_async(work, lambda message: (self.write(f"\n{message}\n", "ok"), self.status.set("bloqué")), "blocage…")

    def show_blocked(self) -> None:
        def work():
            import analysis_tools
            return analysis_tools.blocked_programs()
        def done(items):
            self.clear(); self.write(f"{len(items)} programme(s) bloqué(s)\n", "h")
            for item in items:
                self.write(f"   {item}\n")
        self.run_async(work, done)

    def unblock_all(self) -> None:
        if not messagebox.askyesno("Pare-feu", "Débloquer tous les programmes bloqués par Sentinelle ?", parent=self):
            return
        def work():
            import analysis_tools
            return analysis_tools.unblock_all()
        self.run_async(work, lambda items: (self.write(f"\n{len(items)} programme(s) débloqué(s)\n", "ok")))


# --------------------------------------------------------------------------- 9. audit système
class HardeningApp(ToolFrame):
    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, ctx, "Durcissement", "contrôle de la configuration de sécurité")
        self.note("Vérifie pare-feu, Defender, UAC, SMB1, bureau à distance, compte invité, Secure Boot… et dit quoi corriger."
                  if IS_WINDOWS else "Vérifie les réglages du noyau (ASLR, sysctl), le pare-feu, SSH et les comptes, et dit quoi corriger.")
        self.button("Lancer l'audit", self.run, primary=True)

    def run(self) -> None:
        self.clear()

        def work():
            import analysis_tools
            return analysis_tools.security_audit()

        def done(rows) -> None:
            bad = [r for r in rows if r[1] == "À CORRIGER"]
            self.write(f"{len(rows)} contrôle(s) — {len(bad)} à corriger\n\n", "h" if not bad else "bad")
            for name, state, advice in rows:
                self.write(f"{state:<11}", {"OK": "ok", "À CORRIGER": "bad"}.get(state, "warn"))
                self.write(f"{name}" + (f"  → {advice}" if advice else "") + "\n")
            self.status.set("audit terminé")

        self.run_async(work, done, "audit en cours…")


# --------------------------------------------------------------------------- 10. leurres
class DecoysApp(ToolFrame):
    DEFAULT_PORTS = {"ssh": 2222, "ftp": 2121, "http": 8081, "telnet": 2323}

    def __init__(self, parent: tk.Misc, ctx: AppContext) -> None:
        super().__init__(parent, ctx, "Leurres", "défense par pièges — arrêtée")
        folder = data_dir("leurres")
        self.log = deception.EvidenceLog(folder / "preuves.jsonl")
        self.decoy_dir = tk.StringVar(value=str(Path.home() / "Documents" / "Sauvegardes_perso"))
        self.decoys: deception.DecoyFiles | None = None
        self.manager: deception.DeceptionManager | None = None
        self.events: queue.Queue = queue.Queue()
        self.consent = tk.BooleanVar(value=False)
        self.auto_block = tk.BooleanVar(value=True)
        self.local_only = tk.BooleanVar(value=True)
        self.note("Principe : quiconque touche un piège est un intrus. Faux services (SSH/FTP/Telnet/web) qui font perdre du temps aux scanners, "
                  "faux fichiers « appâts » avec des jetons uniques (si un jeton est utilisé, on sait que le fichier a été volé), blocage automatique "
                  "de l'adresse dans le pare-feu et journal de preuves infalsifiable. Rien n'attaque l'ordinateur de l'intrus.")
        self._row_dir()
        for text, variable in (("Bloquer automatiquement l'adresse (pare-feu, droits administrateur)", self.auto_block),
                               ("Écouter seulement sur cet ordinateur (désélectionne pour tout le réseau local)", self.local_only),
                               ("J'ai compris que ça ouvre des ports sur mon ordinateur", self.consent)):
            tk.Checkbutton(self.form, text=text, variable=variable, bg=BG, fg=TEXT, selectcolor=BG, activebackground=BG,
                           activeforeground=ACCENT, font=(MONO, 9), anchor="w").pack(fill="x")
        self.start_button = self.button("Activer les leurres", self.start, primary=True)
        self.button("Arrêter", self.stop)
        self.button("Rapport de preuves", self.report)
        self.button("Vérifier le journal", self.verify)
        self.button("Adresses bloquées", self.show_blocked)
        self.after(400, self._drain)
        self.after(30000, self._watch_files)
        self.write("Les leurres sont arrêtés. Coche la case de consentement puis « Activer les leurres ».\n", "dim")

    def _row_dir(self) -> None:
        row = tk.Frame(self.form, bg=BG)
        row.pack(fill="x", pady=2)
        tk.Label(row, text="Dossier d'appâts", bg=BG, fg=TEXT, width=16, anchor="w", font=(MONO, 10)).pack(side="left")
        tk.Entry(row, textvariable=self.decoy_dir, bg=ALT, fg=TEXT, insertbackground=ACCENT, relief="flat", font=(MONO, 10)).pack(side="left", fill="x", expand=True)

    # --- cycle de vie ------------------------------------------------------------------------------
    def start(self) -> None:
        if self.manager is not None:
            return
        if not self.consent.get():
            self.write("\nCoche d'abord la case de consentement.\n", "warn"); return
        self.decoys = deception.DecoyFiles(Path(self.decoy_dir.get()))
        try:
            created = self.decoys.create()
            self.manager = deception.DeceptionManager(
                self.log, self.decoys, auto_block=self.auto_block.get(),
                notify=lambda level, title, message: self.events.put(("notify", level, title, message)))
            self.manager.start(dict(self.DEFAULT_PORTS), bind="127.0.0.1" if self.local_only.get() else "0.0.0.0")
        except OSError as error:
            self.manager = None
            self.write(f"\nImpossible de démarrer : {error}\n", "bad"); return
        self.clear()
        self.write("Leurres actifs\n", "ok")
        for name, port in self.DEFAULT_PORTS.items():
            self.write(f"   faux {name:<7} port {port}\n")
        self.write(f"   {len(created)} fichier(s) appât dans {self.decoy_dir.get()}\n")
        self.write("\nL'accès légitime n'a aucune raison de toucher ces pièges : tout contact est journalisé.\n", "dim")
        if self.local_only.get():
            self.write("(Écoute locale seulement : les sondes venant du réseau ne les verront pas.)\n", "warn")
        self.status.set("leurres ACTIFS")

    def stop(self) -> None:
        if self.manager is not None:
            self.manager.stop()
            self.manager = None
            self.write("\nLeurres arrêtés.\n", "warn")
            self.status.set("défense par pièges — arrêtée")

    def cleanup(self) -> None:
        super().cleanup()
        self.stop()

    # --- évènements ----------------------------------------------------------------------------------
    def _drain(self) -> None:
        try:
            while True:
                _kind, level, title, message = self.events.get_nowait()
                self.write(f"[{datetime.now():%H:%M:%S}] {title} — {message}\n", "bad" if level == "error" else "warn")
                self.ctx.desktop.background_notify(level, title, message)
        except queue.Empty:
            pass
        if not self.closed:
            self.after(400, self._drain)

    def _watch_files(self) -> None:
        if self.manager is not None:
            threading.Thread(target=self.manager.check_decoy_files, daemon=True).start()
        if not self.closed:
            self.after(30000, self._watch_files)

    def report(self) -> None:
        text = deception.evidence_report(self.log)
        self.clear()
        self.write(text + "\n")
        target = self.log.path.with_name(f"rapport-{datetime.now():%Y%m%d-%H%M%S}.txt")
        try:
            target.write_text(text, encoding="utf-8")
            self.status.set(f"rapport enregistré : {target}")
        except OSError as error:
            self.status.set(f"rapport non enregistré : {error}")

    def verify(self) -> None:
        intact, bad = self.log.verify()
        self.write("\nJournal INTACT : aucune altération détectée.\n" if intact else f"\nJournal ALTÉRÉ à partir de la ligne {bad} !\n", "ok" if intact else "bad")

    def show_blocked(self) -> None:
        self.run_async(deception.blocked_ips, lambda ips: self.write(f"\n{len(ips)} adresse(s) bloquée(s) : {', '.join(ips) or 'aucune'}\n", "h"))
