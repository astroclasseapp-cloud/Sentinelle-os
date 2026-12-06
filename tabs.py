"""Onglets Protection, Processus, Démarrage, Réseau, Quarantaine, Système et Outils."""

from __future__ import annotations

import csv
import os
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable

import analysis_tools as analysis
import toolbox
from canary import CanaryStore
from realtime import Event, RealtimeGuard, default_watch_folders
from remediation import (INTERPRETERS, AllowList, PersistenceBackups, protection_reason,
                         related_processes)
from scanner import is_archive_member
from winsys import known_folder, relaunch_as_admin, run_command
from linuxsys import default_backend
import policy
from autopilot import save_mode


class Tab(tk.Frame):
    """Base : une rangée de boutons, un tableau et une ligne d'état."""

    title = ""
    columns: tuple[tuple[str, str, int], ...] = ()

    def __init__(self, parent: ttk.Notebook, app) -> None:
        self.app = app
        self.ui = app.theme
        super().__init__(parent, bg=self.ui["BG"])
        self.backend = default_backend()
        self.rows: list = []
        self.bars: list[tk.Frame] = []
        self.status = tk.StringVar(value="Clique sur « actualiser ».")
        self.table: ttk.Treeview | None = None
        self.build()

    def bar(self, buttons, per_row: int = 7) -> list[tk.Button]:
        made = []
        frame = None
        for index, (label, command) in enumerate(buttons):
            if index % per_row == 0:
                frame = tk.Frame(self, bg=self.ui["BG"])
                frame.pack(fill="x", padx=8, pady=(6, 0))
            button = self.app._button(frame, label, command)
            button.pack(side="left", padx=(0, 6))
            made.append(button)
        return made

    def make_table(self, height: int = 8) -> None:
        tk.Label(
            self, textvariable=self.status, bg=self.ui["BG"], fg=self.ui["MUTED"],
            anchor="w", font=(self.ui["MONO"], 9),
        ).pack(side="bottom", fill="x", padx=8, pady=4)
        frame = tk.Frame(self, bg=self.ui["BG"])
        frame.pack(fill="both", expand=True, padx=8, pady=(6, 0))
        self.table = ttk.Treeview(
            frame, columns=[c[0] for c in self.columns], show="headings",
            height=height, selectmode="browse",
        )
        for key, title, width in self.columns:
            self.table.heading(key, text=title)
            self.table.column(key, width=width, minwidth=50, stretch=width >= 200)
        self.table.tag_configure(
            "risk", background=self.ui["ACCENT"], foreground=self.ui["BG"]
        )
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.table.yview)
        self.table.configure(yscrollcommand=scrollbar.set)
        self.table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

    def fill(self, rows: list, values: Callable, risky: Callable = lambda _r: False) -> None:
        self.rows = rows
        self.table.delete(*self.table.get_children())
        for index, row in enumerate(rows):
            self.table.insert(
                "", "end", iid=str(index), values=values(row),
                tags=("risk",) if risky(row) else (),
            )

    def selected(self):
        selection = self.table.selection()
        if not selection:
            self.status.set("Sélectionne d'abord une ligne.")
            return None
        return self.rows[int(selection[0])]

    def run(self, label: str, work: Callable, done: Callable | None = None) -> None:
        self.status.set(f"{label}…")

        def finished(result) -> None:
            self.status.set(f"{label} : terminé.")
            if done:
                done(result)
            elif isinstance(result, str):
                self.status.set(result)

        def failed(error: str) -> None:
            self.status.set(f"{label} impossible : {error}")
            self.app.console.log(f"{label} : {error}", "error")

        self.app.run_async(work, finished, failed)

    def confirm(self, title: str, message: str) -> bool:
        return messagebox.askyesno(title, message, parent=self.app.root)

    def on_show(self) -> None:
        pass

    def build(self) -> None:
        raise NotImplementedError


class ProtectionTab(Tab):
    title = "protection"
    columns = (("time", "HEURE", 90), ("kind", "TYPE", 80), ("message", "ÉVÉNEMENT", 600))

    def build(self) -> None:
        self.guard: RealtimeGuard | None = None
        self.canaries = CanaryStore()
        self.events: list[tuple[str, str, str]] = []
        self.suspended: list = []
        self.panicking = False
        self.threats: dict[str, str] = {}
        self.toggle_button = self.bar((
            ("activer la protection en direct", self.toggle),
            ("poser les leurres anti-rançongiciel", self.place_canaries),
            ("retirer les leurres", self.remove_canaries),
        ))[0]
        self.bar((
            ("neutraliser les alertes", self.neutralize_alerts),
            ("mode panique : figer les suspects", self.panic),
            ("reprendre les processus figés", self.resume),
            ("créer un fichier test EICAR", self.eicar),
        ))
        self.status.set("Protection en direct arrêtée. Elle réagit en quelques secondes "
                        "et ne remplace pas Defender.")
        self.make_table()

    def log(self, kind: str, message: str) -> None:
        from datetime import datetime

        self.events.insert(0, (f"{datetime.now():%H:%M:%S}", kind, message))
        del self.events[500:]
        self.fill(self.events, lambda r: r, lambda r: r[1] == "alerte")

    def toggle(self) -> None:
        if self.guard is not None:
            self.guard.stop()
            self.guard = None
            self.status.set("Protection en direct arrêtée.")
            self.toggle_button.configure(text="[ activer la protection en direct ]")
            self.app.set_guard_state(False)
            return
        processes = self.backend.processes if os.name == "nt" else None
        self.guard = RealtimeGuard(
            default_watch_folders(), self.app.post_guard_event,
            signature_file=self.app.signature_file, rules_file=self.app.rules_file,
            exclusions=self.app.exclusions, processes=processes,
            canaries=self.canaries,
        )
        self.guard.start()
        self.status.set("Protection en direct ACTIVE. Elle réagit en quelques secondes "
                        "et ne remplace pas Defender.")
        self.toggle_button.configure(text="[ arrêter la protection en direct ]")
        self.app.set_guard_state(True)

    def handle(self, event: Event) -> None:
        if event.kind == "arret":
            self.log("info", event.message)
            if self.guard is not None and event.source is self.guard:
                # Arrêt non demandé : l'interface ne doit pas rester sur « ACTIVE ».
                self.guard = None
                self.toggle_button.configure(text="[ activer la protection en direct ]")
                self.status.set("ATTENTION : la protection en direct s'est arrêtée.")
                self.app.set_guard_state(False)
                self.app.root.bell()
            return
        self.log(event.kind, event.message)
        if event.kind != "info":
            self.app.console.log(event.message, "warn")
        for finding in event.findings:
            self.log("alerte", f"{finding.severity} · {finding.category} · {finding.path}")
            if (is_archive_member(finding.path)
                    or finding.severity not in ("Élevée", "Critique")):
                continue
            self.threats[finding.path] = finding.sha256
        autopilot = getattr(self.app, "autopilot", None)
        if autopilot is not None:
            if event.findings:
                autopilot.submit_findings(event.findings)
            # Un leurre simplement supprimé à la main ne justifie pas de figer des programmes.
            if event.message.startswith("RANÇONGICIEL") and "modifié" in event.message:
                autopilot.submit_canary(event.message)
        if event.kind == "alerte" and (not event.findings or any(
            f.severity in ("Élevée", "Critique") for f in event.findings
        )):
            self.app.root.bell()

    def neutralize_alerts(self) -> None:
        targets = {p: h for p, h in self.threats.items() if Path(p).is_file()}
        if not targets:
            self.status.set("Aucune alerte à neutraliser.")
            return
        self.app.neutralize(targets)

    def place_canaries(self) -> None:
        folders = [known_folder(name) for name in ("Documents", "Desktop", "Pictures")]
        if self.confirm("Leurres", "Sentinelle va créer de petits fichiers leurres "
                        "« !000_sentinelle_leurre_… » dans Documents, Bureau et Images. "
                        "Continuer ?"):
            self.run("Pose des leurres", lambda: self.canaries.place(folders),
                     lambda n: self.log("info", f"{n} leurre(s) créé(s). Active la protection "
                                                "en direct pour les surveiller."))

    def remove_canaries(self) -> None:
        self.run("Retrait des leurres", self.canaries.remove,
                 lambda n: self.log("info", f"{n} leurre(s) retiré(s)."))

    def panic(self) -> None:
        if not self.confirm(
            "Mode panique",
            "Figer les programmes lancés depuis Téléchargements, Temp ou Public ?\n"
            "Rien n'est supprimé ; tu pourras les reprendre.",
        ):
            return

        def work():
            frozen, errors = 0, []
            for process in self.backend.processes():
                if process.pid in (os.getpid(), os.getppid()):
                    continue
                if analysis.location_risks(process.image, process.name):
                    try:
                        self.backend.suspend(process)
                    except OSError as error:
                        errors.append(f"{process.name} : {error}")
                        continue
                    # Noté tout de suite : même si la suite échoue, on peut reprendre.
                    self.suspended.append(process)
                    frozen += 1
            return frozen, errors

        def done(result) -> None:
            self.panicking = False
            frozen, errors = result
            for process in self.suspended[len(self.suspended) - frozen:]:
                self.log("alerte", f"Figé : {process.name} (PID {process.pid}) {process.image}")
            for message in errors:
                self.log("erreur", message)
            self.status.set(f"{frozen} processus figé(s).")

        if not self.panicking:
            self.panicking = True
            self.run("Mode panique", work, done)

    def resume(self) -> None:
        def work():
            failures = 0
            for process in list(self.suspended):
                try:
                    self.backend.resume(process)
                except OSError:
                    failures += 1
                else:
                    self.suspended.remove(process)
            return failures

        self.run("Reprise", work, lambda failures: self.log(
            "info", f"Reprise terminée, {failures} échec(s)."))

    def eicar(self) -> None:
        folder = filedialog.askdirectory(title="Dossier du fichier test (ex. Téléchargements)")
        if folder:
            self.run("Fichier test", lambda: analysis.create_eicar(folder),
                     lambda p: self.log("info", f"Fichier test inoffensif créé : {p} "
                                                "(Defender peut le supprimer aussitôt)."))


class AITab(Tab):
    """Rapport et débogage de l'autopilote : lecture seule, il décide et agit tout seul."""

    title = "ia"
    columns = (("time", "HEURE", 80), ("kind", "TYPE", 80), ("action", "ACTION", 130),
               ("target", "CIBLE", 330), ("detail", "DÉTAIL", 520))

    def build(self) -> None:
        self.mode = tk.StringVar(value=getattr(self.app.autopilot, "mode", "équilibré"))
        self.pause_button = self.bar((
            ("pause", self.toggle_pause), ("patrouille maintenant", self.app_call("patrol_now")),
            ("annuler les actions", self.undo), ("approuver la sélection", self.approve),
            ("copier le rapport", self.copy_report),
        ))[0]
        row = tk.Frame(self, bg=self.ui["BG"])
        row.pack(fill="x", padx=8, pady=(6, 0))
        tk.Label(row, text="mode autopilote", bg=self.ui["BG"], fg=self.ui["MUTED"],
                 font=(self.ui["MONO"], 9)).pack(side="left", padx=(0, 6))
        selector = ttk.Combobox(row, textvariable=self.mode, values=policy.MODES,
                                state="readonly", width=12, font=(self.ui["MONO"], 9))
        selector.pack(side="left")
        selector.bind("<<ComboboxSelected>>", self.change_mode)
        self.explanation = tk.Label(row, text="", bg=self.ui["BG"], fg=self.ui["MUTED"],
                                    font=(self.ui["MONO"], 9))
        self.explanation.pack(side="left", padx=10)
        self.counters = tk.StringVar(value="Autopilote non démarré.")
        tk.Label(self, textvariable=self.counters, bg=self.ui["BG"], fg=self.ui["ACCENT"],
                 anchor="w", font=(self.ui["MONO"], 9, "bold")).pack(fill="x", padx=8, pady=(4, 0))
        self.entries: list = []
        self.make_table()
        self.status.set("Cerbère décide et agit seul. Cet onglet est le rapport : "
                        "rien à configurer, sauf le mode.")
        self.change_mode()

    def app_call(self, name: str):
        return lambda: getattr(self.app.autopilot, name)()

    def change_mode(self, _event=None) -> None:
        mode = self.mode.get()
        self.explanation.configure(text=policy.DESCRIPTIONS[mode])
        autopilot = getattr(self.app, "autopilot", None)
        if autopilot is not None:
            autopilot.set_mode(mode)
            try:
                save_mode(mode)
            except OSError:
                pass

    def toggle_pause(self) -> None:
        autopilot = self.app.autopilot
        autopilot.pause(not autopilot.paused)
        self.pause_button.configure(text="[ reprendre ]" if autopilot.paused else "[ pause ]")

    def add(self, entry) -> None:
        self.entries.append(entry)
        self.rows = self.entries
        iid = str(len(self.entries) - 1)
        self.table.insert("", 0, iid=iid, values=(entry.time, entry.kind, entry.action,
                                                  entry.target, entry.detail),
                          tags=("risk",) if entry.kind in ("action", "erreur") else ())
        if len(self.table.get_children()) > 1000:
            self.table.delete(self.table.get_children()[-1])
        autopilot = self.app.autopilot
        stats = autopilot.stats
        self.counters.set(
            f"autopilote {'EN PAUSE' if autopilot.paused else 'actif'} · mode {autopilot.mode} · "
            f"{stats['signaux']} signaux · {stats['actions']} actions · {stats['refus']} refus · "
            f"{stats['erreurs']} erreurs · {stats['patrouilles']} patrouilles")
        if entry.kind == "action" and entry.action in ("freeze", "block_network", "neutralize",
                                                       "disable_startup", "panic"):
            self.app.console.log(f"Autopilote : {entry.action} {entry.target} — {entry.detail}", "warn")
            self.app.root.bell()
        if entry.kind == "erreur" and "SÉCURITÉ" in entry.action:
            self.pause_button.configure(text="[ reprendre ]")
            self.app.root.bell()

    def undo(self) -> None:
        if self.confirm("Annuler", "Reprendre les programmes figés et retirer les blocages "
                        "réseau posés par l'autopilote ?"):
            self.run("Annulation", self.app.autopilot.undo_all)

    def approve(self) -> None:
        row = self.selected()
        if not row:
            return
        if not (row.target and Path(row.target).is_file()):
            self.status.set("Sélectionne une ligne dont la cible est un fichier existant.")
        elif self.confirm("Approuver", f"Déclarer normal :\n{row.target}\n"
                                       "L'autopilote n'agira plus dessus."):
            self.run("Approbation", lambda: self.app.autopilot.approve(row.target))

    def copy_report(self) -> None:
        text = "\n".join(f"{e.time} {e.kind} {e.action} {e.target} {e.detail}"
                         for e in reversed(self.entries))
        self.app.root.clipboard_clear()
        self.app.root.clipboard_append(text)
        self.status.set(f"{len(self.entries)} lignes copiées dans le presse-papiers.")


class ProcessTab(Tab):
    title = "processus"
    columns = (("pid", "PID", 70), ("name", "NOM", 180), ("risk", "INDICES", 300),
               ("image", "EMPLACEMENT", 420))

    def build(self) -> None:
        self.bar((
            ("actualiser", self.on_show), ("analyser le fichier", self.scan),
            ("figer", lambda: self.act("figer", self.backend.suspend)),
            ("reprendre", lambda: self.act("reprendre", self.backend.resume)),
            ("arrêter", self.kill), ("bloquer réseau", self.block),
            ("neutraliser", self.neutralize),
        ))
        self.make_table()

    def on_show(self) -> None:
        def work():
            rows = [(p, analysis.location_risks(p.image, p.name) + analysis.command_risks(p.command))
                    for p in self.backend.detailed_processes()]
            return sorted(rows, key=lambda r: (not r[1], r[0].name.lower()))

        self.run("Lecture des processus", work, lambda rows: self.fill(
            rows,
            lambda r: (r[0].pid, r[0].name, ", ".join(r[1]), r[0].image or "(accès refusé)"),
            lambda r: bool(r[1]),
        ))

    def allowed(self, process) -> bool:
        if process.image and related_processes([process], process.image, {os.getpid(), os.getppid()}):
            if protection_reason(process.image) is None:
                return True
        self.status.set("Action refusée : processus système, Sentinelle ou accès impossible.")
        return False

    def act(self, label: str, action: Callable) -> None:
        row = self.selected()
        if row and self.allowed(row[0]):
            self.run(f"{label} {row[0].name}", lambda: action(row[0]))

    def kill(self) -> None:
        row = self.selected()
        if row and self.allowed(row[0]) and self.confirm(
            "Arrêter", f"Arrêter {row[0].name} (PID {row[0].pid}) ? "
                       "Les données non enregistrées seront perdues."
        ):
            self.run("Arrêt", lambda: self.backend.terminate(row[0]), lambda _r: self.on_show())

    def scan(self) -> None:
        row = self.selected()
        if row and row[0].image:
            self.app.scan_from_tab((Path(row[0].image),), f"Analyse de {row[0].name}")

    def block(self) -> None:
        row = self.selected()
        if row and self.allowed(row[0]) and self.confirm(
            "Pare-feu", f"Bloquer tout le réseau pour :\n{row[0].image} ?\n(droits administrateur)"
        ):
            self.run("Blocage réseau", lambda: analysis.block_program(row[0].image))

    def neutralize(self) -> None:
        row = self.selected()
        if not row or not row[0].image:
            return
        if row[0].name.lower() in INTERPRETERS:
            # Retirer python.exe ou node.exe laisserait le script malveillant en place.
            self.app._show_output("Interpréteur", [
                f"{row[0].name} exécute des scripts : c'est le script qu'il faut neutraliser.",
                "Analyse-le depuis l'onglet scan, ou arrête ce processus avec « arrêter ».",
                "", "Commande :", row[0].command or "(inaccessible)",
            ])
            return
        self.app.neutralize({row[0].image: ""})


class StartupTab(Tab):
    title = "démarrage"
    columns = (("kind", "TYPE", 90), ("name", "NOM", 220), ("state", "ÉTAT", 90),
               ("risk", "INDICES", 240), ("command", "COMMANDE", 420))

    def build(self) -> None:
        self.backups = PersistenceBackups()
        self.bar((
            ("actualiser", self.on_show), ("désactiver", self.disable),
            ("rétablir…", self.restore),
        ))
        self.make_table()

    def on_show(self) -> None:
        def work():
            entries, errors = self.backend.persistence()
            rows = [(e, analysis.command_risks(e.command)) for e in entries]
            return sorted(rows, key=lambda r: (not r[1], r[0].kind, r[0].name.lower())), errors

        def done(result) -> None:
            rows, errors = result
            self.fill(rows, lambda r: (
                r[0].kind, r[0].name, "actif" if r[0].enabled else "désactivé",
                ", ".join(r[1]), r[0].command,
            ), lambda r: bool(r[1]) and r[0].enabled)
            if errors:
                self.status.set("Liste partielle : " + " | ".join(errors)[:200])

        self.run("Lecture du démarrage automatique", work, done)

    def disable(self) -> None:
        row = self.selected()
        if not row:
            return
        entry = row[0]
        if not entry.enabled:
            self.status.set("Cette entrée est déjà désactivée.")
            return
        windows = os.environ.get("SystemRoot", r"C:\Windows").lower()
        command = os.path.expandvars(entry.command).lower().strip('" ')
        if entry.kind == "service" and (command.startswith(windows) or "\\systemroot\\" in command):
            self.status.set("Refusé : service de Windows.")
            return
        if entry.kind == "tache" and entry.location.lower().startswith("\\microsoft\\"):
            self.status.set("Refusé : tâche de Windows.")
            return
        if self.confirm("Désactiver", f"Désactiver « {entry.name} » ?\n{entry.command}\n\n"
                                      "Une sauvegarde permet de le rétablir."):
            self.run("Désactivation", lambda: self.backups.disable(self.backend, entry),
                     lambda _r: self.on_show())

    def restore(self) -> None:
        try:
            records = self.backups.load()
        except (OSError, ValueError) as error:
            self.status.set(str(error))
            return
        if not records:
            self.status.set("Aucune entrée désactivée par Sentinelle.")
            return
        window = tk.Toplevel(self.app.root, bg=self.ui["BG"])
        window.title("Rétablir le démarrage")
        window.geometry("820x340")
        listbox = tk.Listbox(
            window, bg=self.ui["BG"], fg=self.ui["TEXT"], font=(self.ui["MONO"], 9),
            selectbackground=self.ui["HOVER"],
        )
        for record in records:
            listbox.insert("end", f"{record['kind']:<9} {record['name']}  —  {record['command']}")
        listbox.pack(fill="both", expand=True, padx=8, pady=8)

        def apply() -> None:
            selection = listbox.curselection()
            if selection and self.confirm(
                "Rétablir", "Réactiver cette entrée ? Vérifie qu'elle n'est pas malveillante."
            ):
                window.destroy()
                self.run("Rétablissement",
                         lambda: self.backups.restore(
                             self.backend, records[selection[0]].get("id")),
                         lambda _r: self.on_show())

        self.app._button(window, "rétablir la sélection", apply).pack(pady=(0, 8))


class NetworkTab(Tab):
    title = "réseau"
    columns = (("program", "PROGRAMME", 220), ("pid", "PID", 70), ("state", "ÉTAT", 120),
               ("local", "ADRESSE LOCALE", 220), ("remote", "ADRESSE DISTANTE", 260))

    def build(self) -> None:
        self.bar((
            ("connexions", self.on_show), ("bloquer ce programme", self.block),
            ("programmes bloqués", lambda: self.show("Blocages", analysis.blocked_programs)),
            ("tout débloquer", self.unblock),
        ))
        self.bar((
            ("fichier hosts", lambda: self.show("Fichier hosts", toolbox.check_hosts)),
            ("wi-fi", lambda: self.show("Wi-Fi", toolbox.wifi_status)),
            ("vider le cache DNS", lambda: self.run("Cache DNS", analysis.flush_dns)),
        ))
        self.make_table()

    def show(self, title: str, work: Callable) -> None:
        self.run(title, work, lambda lines: self.app._show_output(title, lines))

    def on_show(self) -> None:
        def work():
            if os.name != "nt":
                raise OSError("Nécessite Windows.")
            tasks = run_command(["tasklist.exe", "/FO", "CSV", "/NH"])
            names = {r[1]: r[0] for r in csv.reader(tasks.splitlines()) if len(r) > 1}
            rows = []
            for line in run_command(["netstat.exe", "-ano", "-p", "TCP"]).splitlines():
                parts = line.split()
                if len(parts) == 5 and parts[0] == "TCP":
                    rows.append((names.get(parts[4], "?"), parts[4], parts[3], parts[1], parts[2]))
            return sorted(rows, key=lambda r: (r[4].startswith(("0.0.0.0", "127.", "[::")), r[0]))

        self.run("Lecture des connexions", work, lambda rows: self.fill(rows, lambda r: r))

    def block(self) -> None:
        row = self.selected()
        if not row:
            return

        def work():
            match = [p for p in self.backend.processes() if str(p.pid) == row[1]]
            if not match or not match[0].image:
                raise OSError("Emplacement du programme introuvable.")
            if protection_reason(match[0].image):
                raise OSError("Programme protégé.")
            return match[0].image

        def found(image: str) -> None:
            if self.confirm("Pare-feu", f"Bloquer tout le réseau pour :\n{image} ?"):
                self.run("Blocage réseau", lambda: analysis.block_program(image))

        self.run("Recherche du programme", work, found)

    def unblock(self) -> None:
        if self.confirm("Pare-feu", "Supprimer tous les blocages créés par Sentinelle ?"):
            self.show("Déblocage", analysis.unblock_all)


class QuarantineTab(Tab):
    title = "quarantaine"
    columns = (("date", "DATE (UTC)", 190), ("state", "ÉTAT", 90), ("size", "OCTETS", 90),
               ("path", "EMPLACEMENT D'ORIGINE", 480), ("hash", "SHA-256", 170))

    def build(self) -> None:
        self.bar((
            ("actualiser", self.on_show), ("restaurer…", self.restore),
            ("détruire définitivement", self.delete),
        ))
        self.make_table()

    def store(self):
        from quarantine import QuarantineStore

        return QuarantineStore()

    def on_show(self) -> None:
        self.run("Lecture de la quarantaine", lambda: list(self.store().entries()),
                 lambda rows: self.fill(rows, lambda e: (
                     e.created_at, "restauré" if e.status == "restored" else "isolé",
                     e.size, e.original_path, e.sha256)))

    def restore(self) -> None:
        entry = self.selected()
        if not entry or not self.confirm(
            "Restaurer", "Un fichier isolé peut être dangereux. Le restaurer quand même ?"
        ):
            return
        destination = filedialog.asksaveasfilename(
            title="Restaurer sous", initialfile=Path(entry.original_path).name
        )
        if destination:
            def work():
                # Autorisé avant l'écriture : la protection en direct n'y touchera pas.
                AllowList().add(entry.sha256)
                return self.store().restore(entry.identifier, destination)

            self.run("Restauration", work, lambda _r: self.on_show())

    def delete(self) -> None:
        entry = self.selected()
        if entry and self.confirm("Détruire", "Supprimer définitivement cette copie ?\n"
                                              f"{entry.original_path}"):
            self.run("Destruction", lambda: self.store().delete(entry.identifier),
                     lambda _r: self.on_show())


class SystemTab(Tab):
    title = "système"
    columns = (("name", "CONTRÔLE", 360), ("state", "ÉTAT", 140), ("advice", "CONSEIL", 460))

    def build(self) -> None:
        self.bar((
            ("lancer l'audit", self.on_show),
            ("afficher les extensions", lambda: self.run("Extensions", analysis.show_extensions)),
            ("mettre à jour Defender", lambda: self.run("Mise à jour", analysis.update_defender)),
            ("analyse hors ligne Defender", self.offline),
        ))
        self.bar((
            ("ouvrir Sécurité Windows", lambda: self.open("windowsdefender:")),
            ("ouvrir Windows Update", lambda: self.open("ms-settings:windowsupdate")),
            ("réparer Windows (sfc)", self.repair),
            ("relancer en administrateur", self.elevate),
        ))
        self.make_table()

    def on_show(self) -> None:
        def done(rows) -> None:
            self.fill(rows, lambda r: r, lambda r: r[1] == "À CORRIGER")
            good = sum(r[1] == "OK" for r in rows)
            self.status.set(f"Score de configuration : {good}/{len(rows)} contrôles OK "
                            "(ce n'est pas une preuve d'absence de virus).")

        self.run("Audit de sécurité", analysis.security_audit, done)

    def open(self, uri: str) -> None:
        try:
            os.startfile(uri)  # type: ignore[attr-defined]
        except (AttributeError, OSError) as error:
            self.status.set(f"Ouverture impossible : {error}")

    def offline(self) -> None:
        if self.confirm("Analyse hors ligne", "Le PC va REDÉMARRER pour que Defender "
                        "l'analyse avant le démarrage de Windows. Enregistre ton travail. "
                        "Continuer ?"):
            self.run("Analyse hors ligne", analysis.defender_offline_scan)

    def repair(self) -> None:
        if self.confirm("Réparer", "Lancer « sfc /scannow » dans une fenêtre administrateur ?"):
            try:
                import ctypes

                ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", "cmd.exe", "/k sfc /scannow", None, 1
                )
            except (AttributeError, OSError) as error:
                self.status.set(f"Impossible : {error}")

    def elevate(self) -> None:
        try:
            relaunch_as_admin()
        except OSError as error:
            self.status.set(str(error))
            return
        self.app._close_app()


class ToolsTab(Tab):
    title = "outils"

    def build(self) -> None:
        app = self.app
        groups = (
            ("analyses ciblées", (
                ("clés USB", app._start_usb_scan), ("fichiers récents", app._start_recent_scan),
                ("surveiller un dossier", app._show_folder_monitor),
                ("planifier", app._show_scheduler),
            )),
            ("examiner un fichier", (
                ("rapport complet", lambda: self.file_tool("Rapport", analysis.file_report)),
                ("textes cachés", lambda: self.file_tool("Textes", analysis.extract_strings)),
                ("empreintes", app._tool_hash), ("liste noire", app._tool_block),
                ("chercher sur VirusTotal", self.virustotal),
                ("signature Windows", self.signature),
            )),
            ("réseau et système", (
                ("netstat", app._tool_netstat), ("ports", app._tool_ports),
                ("état sécurité", app._tool_status), ("mises à jour", app._tool_updates),
                ("diagnostic", app._show_diagnostics),
            )),
            ("fichiers et disques", (
                ("mémoriser un dossier", app._tool_baseline),
                ("voir les changements", app._tool_verify),
                ("plus gros fichiers", app._tool_bigfiles), ("doublons", app._tool_duplicates),
                ("disques", app._tool_disks),
            )),
            ("mots de passe et rapports", (
                ("générer", app._tool_passgen), ("évaluer", app._tool_passcheck),
                ("rapport HTML", app._tool_report), ("historique", app._show_history),
                ("journal", app._show_audit_log),
            )),
        )
        for title, buttons in groups:
            tk.Label(
                self, text=(f" ▓▒░ {title.upper()} " if self.ui.get("IS_HACKER", True) else f"  {title.capitalize()}"), anchor="w", bg=self.ui["PANEL_ALT"],
                fg=self.ui["TEXT"], font=(self.ui["MONO"], 9, "bold"),
            ).pack(fill="x", padx=8, pady=(8, 0))
            for button in self.bar(buttons):
                app.mode_buttons.append(button)
        tk.Label(
            self, textvariable=self.status, bg=self.ui["BG"], fg=self.ui["MUTED"],
            anchor="w", font=(self.ui["MONO"], 9),
        ).pack(side="bottom", fill="x", padx=8, pady=4)
        self.status.set("")

    def file_tool(self, title: str, function: Callable) -> None:
        path = filedialog.askopenfilename(title=title)
        if path:
            self.run(title, lambda: function(path),
                     lambda lines: self.app._show_output(title, lines))

    def virustotal(self) -> None:
        path = filedialog.askopenfilename(title="Fichier à chercher")
        if not path:
            return

        def found(hashes: dict) -> None:
            if self.confirm("VirusTotal", "Ouvrir le navigateur sur VirusTotal avec "
                            "l'empreinte du fichier ?\nSeule l'empreinte est transmise."):
                webbrowser.open("https://www.virustotal.com/gui/file/" + hashes["sha256"])

        self.run("Empreinte", lambda: toolbox.file_hashes(path), found)

    def signature(self) -> None:
        from authenticode import verify_authenticode

        path = filedialog.askopenfilename(title="Programme à vérifier")
        if path:
            self.run("Signature", lambda: verify_authenticode(path),
                     lambda r: self.app._show_output("Signature", [path, "", str(r)]))


TAB_CLASSES = (ProtectionTab, AITab, ProcessTab, StartupTab, NetworkTab, QuarantineTab,
               SystemTab, ToolsTab)
