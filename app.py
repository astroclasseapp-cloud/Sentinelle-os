from __future__ import annotations

import json
import os
import platform
import queue
import sqlite3
import subprocess
import sys
import threading
from dataclasses import asdict, replace
from datetime import datetime, timezone
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from audit_log import AuditLog
from notify_policy import NotificationPolicy
from autopilot import Autopilot, SystemExecutor, load_mode
from boot_screen import BootScreen
from defender import run_defender_scan
import toolbox
from system_targets import active_targets, full_scan_targets
from tabs import TAB_CLASSES
from winsys import relaunch_as_admin
from terminal_widgets import Console, TerminalProgress
from authenticode import AuthenticodeResult, verify_authenticode
from behavior_guard import MutationBurstGuard
from diagnostics import collect_diagnostics
from hacker_widgets import HackerBanner, Win11Header
from folder_monitor import FileChange, FolderMonitor
from history import ScanHistory
from local_rules import RULES_FILE, load_local_rules
from process_inventory import InventoryResult, collect_inventory
from remediation import Neutralizer, installed_location, protection_reason
from report_filters import filter_findings
from scheduler import create_daily_scan, remove_daily_scan
from settings_store import AppPreferences, SettingsStore, profile_preferences
from signature_updates import import_signature_database, update_from_malwarebazaar
from scanner import (
    SIGNATURE_FILE,
    is_archive_member,
    Finding,
    ScanProgress,
    ScanResult,
    load_signatures,
    quick_scan_targets,
    scan_paths,
)


# Thème : win11 (par défaut) ou hacker, voir themes.py
import themes

THEME = themes.current()
IS_HACKER = THEME["name"] == "hacker"
BG, PANEL, PANEL_ALT, TEXT, MUTED = THEME["BG"], THEME["PANEL"], THEME["PANEL_ALT"], THEME["TEXT"], THEME["MUTED"]
ACCENT, WARNING, DANGER, HOVER, BORDER = THEME["ACCENT"], THEME["WARNING"], THEME["DANGER"], THEME["HOVER"], THEME["BORDER"]
BAR_BG, BAR_FG, BTN_BG, BTN_FG = THEME["BAR_BG"], THEME["BAR_FG"], THEME["BTN_BG"], THEME["BTN_FG"]
SEL_BG, SEL_FG, HEAD_BG, HEAD_FG, DISABLED = THEME["SEL_BG"], THEME["SEL_FG"], THEME["HEAD_BG"], THEME["HEAD_FG"], THEME["DISABLED"]
MONO = THEME["MONO"]


PANE_TITLES = {"scan": "Analyse", "sysinfo": "Informations système", "journalctl -f": "Journal", "résultats": "Résultats"}


class SentinelleApp:
    def __init__(
        self,
        root: tk.Misc,
        initial_target: str | None = None,
        embedded: bool = False,
    ) -> None:
        self.root = root
        # embedded : l'appli vit dans une fenêtre de Sentinelle OS (sos/), sans
        # fenêtre système propre ni écran de démarrage.
        self.embedded = embedded
        self._close_confirmed = False
        self.notifier = None  # fonction(niveau, titre, message) fournie par l'hôte (OS)
        self.notice_policy = NotificationPolicy()
        self.splash: tk.Misc | None = None
        if not embedded:
            self.root.title("Sentinelle | Protection locale")
            self.root.geometry("1240x800")
            self.root.minsize(1100, 700)
        self.root.configure(bg=BG)
        for widget in ("Button", "Checkbutton", "Menubutton", "Entry"):
            self.root.option_add(f"*{widget}.highlightThickness", 0)
        if not embedded:
            self.root.withdraw()

        self.messages: queue.Queue[tuple[str, object]] = queue.Queue()
        self.autopilot = Autopilot(SystemExecutor(), self.post_report, mode=load_mode())
        self.autopilot.scan = self._patrol_scan
        self.autopilot.patrol_targets = self._patrol_targets
        self.autopilot.deep_targets = lambda: list(full_scan_targets())
        self.neutralize_lock = threading.Lock()
        self.neutralizing: set[str] = set()
        self.tabs: dict[str, object] = {}
        self.cancel_event: threading.Event | None = None
        self.pause_event: threading.Event | None = None
        self.last_findings: tuple[Finding, ...] = ()
        self.last_result: ScanResult | None = None
        self.history_store = ScanHistory()
        self.settings_store = SettingsStore()
        self.settings_error: str | None = None
        self.preference_warnings: list[str] = []
        try:
            preferences = self.settings_store.load()
        except (OSError, ValueError) as error:
            preferences = AppPreferences()
            self.settings_error = str(error)
        self.audit_log: AuditLog | None = None
        self.audit_error: str | None = None
        try:
            self.audit_log = AuditLog()
        except (OSError, sqlite3.Error, ValueError) as error:
            self.audit_error = str(error)
        self.folder_monitor: FolderMonitor | None = None
        self.behavior_guard = MutationBurstGuard()
        self.scan_archives = tk.BooleanVar(value=preferences.scan_archives)
        self.scan_amsi = tk.BooleanVar(value=preferences.scan_amsi)
        self.use_cache = tk.BooleanVar(value=preferences.use_cache)
        self.worker_count = tk.StringVar(
            value="Auto" if preferences.workers is None else str(preferences.workers)
        )
        self.profile_name = tk.StringVar(value=preferences.profile)
        self.signature_file = preferences.signature_file or str(SIGNATURE_FILE)
        self.rules_file = preferences.rules_file or str(RULES_FILE)
        if preferences.signature_file and not Path(preferences.signature_file).is_file():
            self.preference_warnings.append(
                "La base de signatures enregistrée est introuvable; la base par défaut sera utilisée."
            )
            self.signature_file = str(SIGNATURE_FILE)
        if preferences.rules_file and not Path(preferences.rules_file).is_file():
            self.preference_warnings.append(
                "Le fichier de règles enregistré est introuvable; les règles par défaut seront utilisées."
            )
            self.rules_file = str(RULES_FILE)
        self.selected_directory = tk.StringVar(value="Aucun dossier sélectionné")
        self.status = tk.StringVar(value="Prêt à analyser")
        self.stats = tk.StringVar(value="0 fichiers analysés · 0 éléments à vérifier")
        self.filter_query = tk.StringVar()
        self.filter_severity = tk.StringVar(value="Tous")
        self.filter_layer = tk.StringVar(value="Toutes")

        self._build_splash()
        if initial_target is not None:
            target = Path(initial_target)
            self.selected_directory.set(str(target))
            self.initial_target = target
        else:
            self.initial_target = None
        self.selected_paths: tuple[Path, ...] | None = None
        if self.initial_target is not None:
            self.selected_paths = (self.initial_target,)

    def _build_splash(self) -> None:
        if self.embedded:
            self.root.after(20, self._show_dashboard)
            return
        self.root.deiconify()
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        self.root.geometry(
            f"1240x800+{max(0, (screen_width - 1240) // 2)}+"
            f"{max(0, (screen_height - 800) // 2)}"
        )
        self.splash = BootScreen(self.root, (MONO, 11), self._show_dashboard)
        self.splash.pack(fill="both", expand=True)

    def _show_dashboard(self) -> None:
        if not self.root.winfo_exists():
            return
        if self.splash is not None:
            self.splash.destroy()
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._close_app)
        self.root.after(120, self._drain_messages)
        self.root.after(1500, self._start_autopilot)
        warnings = []
        if self.settings_error:
            warnings.append(f"Réglages ignorés : {self.settings_error}")
        warnings.extend(self.preference_warnings)
        if self.audit_error:
            warnings.append(f"Journal indisponible : {self.audit_error}")
        if warnings:
            messagebox.showwarning(
                "Configuration Sentinelle",
                "\n".join(warnings),
                parent=self.root,
            )
        if self.initial_target is not None:
            self.root.after(
                250,
                lambda: self._start_scan(
                    (self.initial_target,), "Analyse depuis le menu contextuel"
                ),
            )

    def _close_app(self) -> None:
        if self.neutralizing and not messagebox.askyesno(
            "Neutralisation en cours",
            "Une menace est en cours de neutralisation. Fermer quand même ?",
            parent=self.root,
        ):
            return
        protection = self.tabs.get("protection")
        if protection is not None:
            frozen = len(protection.suspended) + self.autopilot.executor.prune()
            if protection.panicking:
                frozen += 1
            if frozen:
                answer = messagebox.askyesnocancel(
                    "Programmes figés",
                    f"{frozen} programme(s) figé(s) par Sentinelle le resteront après la "
                    "fermeture.\n\nOui : les reprendre puis fermer\nNon : fermer en les "
                    "laissant figés\nAnnuler : rester dans Sentinelle",
                    parent=self.root,
                )
                if answer is None:
                    return
                if answer:
                    self._resume_frozen()
        self._close_confirmed = True
        self._stop_background()
        self.root.destroy()

    def _resume_frozen(self) -> None:
        """Reprend les programmes que Sentinelle avait figés (autopilote et protection)."""
        protection = self.tabs.get("protection")
        self.autopilot.executor.resume_all()
        if protection is not None:
            for process in list(protection.suspended):
                try:
                    protection.backend.resume(process)
                except OSError:
                    pass

    def _stop_background(self) -> None:
        """Arrête garde, autopilote, surveillance et analyse (sans question ; idempotent)."""
        protection = self.tabs.get("protection")
        if protection is not None and protection.guard is not None:
            protection.guard.stop()
        self.autopilot.stop()
        if self.folder_monitor is not None:
            self.folder_monitor.stop()
        if self.cancel_event is not None:
            self.cancel_event.set()

    def _build_ui(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        flat = {"bordercolor": BORDER, "lightcolor": BG, "darkcolor": BG}
        style.configure(
            "Treeview", background=BG, foreground=TEXT, fieldbackground=BG,
            rowheight=24, font=(MONO, 9), **flat,
        )
        style.configure(
            "Treeview.Heading", background=HEAD_BG, foreground=HEAD_FG,
            relief="flat", font=(MONO, 9, "bold"), **flat,
        )
        style.map("Treeview", background=[("selected", HOVER)])
        style.map("Treeview.Heading", background=[("active", MUTED)])
        style.configure(
            "TCombobox", fieldbackground=BG, background=BG, foreground=TEXT,
            arrowcolor=TEXT, **flat,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", BG)], foreground=[("readonly", TEXT)],
            background=[("active", HOVER)],
        )
        style.configure(
            "TEntry", fieldbackground=BG, foreground=TEXT, insertcolor=TEXT, **flat,
        )
        style.configure(
            "Vertical.TScrollbar", background=PANEL_ALT, troughcolor=BG,
            arrowcolor=TEXT, **flat,
        )
        style.map("Vertical.TScrollbar", background=[("active", HOVER)])
        style.configure(
            "TNotebook", background=BG, tabmargins=(0, 0, 0, 0), **flat,
        )
        style.configure(
            "TNotebook.Tab", background=PANEL_ALT, foreground=TEXT, padding=(11, 3) if IS_HACKER else (16, 7),
            font=(MONO, 9, "bold"), **flat,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", SEL_BG), ("active", HOVER)],
            foreground=[("selected", SEL_FG)],
            padding=[("selected", (11, 3))], expand=[("selected", (0, 0, 0, 0))],
        )
        self.root.option_add("*TCombobox*Listbox.background", BG)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", HOVER)

        shell = tk.Frame(self.root, bg=BG)
        shell.pack(fill="both", expand=True, padx=8, pady=6)

        # Barre d'état, comme dans un gestionnaire de fenêtres en mosaïque.
        topbar = tk.Frame(shell, bg=BAR_BG)
        topbar.pack(fill="x", pady=(0, 6))
        tk.Label(
            topbar, text=" >_ root " if IS_HACKER else "  Sécurité Sentinelle  ", bg=ACCENT, fg="#000000", font=(MONO, 10, "bold"),
        ).pack(side="left")
        self.mode_text = tk.StringVar()
        self.set_guard_state(False)
        tk.Label(
            topbar, textvariable=self.mode_text,
            bg=BAR_BG, fg=BAR_FG, font=(MONO, 9, "bold"),
        ).pack(side="left")
        self.clock = tk.StringVar()
        tk.Label(
            topbar, textvariable=self.clock, bg=BAR_BG, fg=BAR_FG, font=(MONO, 9, "bold"),
        ).pack(side="right", padx=8)
        self.status_label = tk.Label(
            topbar, textvariable=self.status, bg=PANEL_ALT, fg=ACCENT,
            padx=10, font=(MONO, 9, "bold"),
        )
        self.status_label.pack(side="right")
        self._tick_clock()

        self.banner = HackerBanner(shell, MONO) if IS_HACKER else Win11Header(shell)
        self.banner.pack(fill="x", pady=(0, 6))
        self.root.bind("<F11>", self._toggle_fullscreen)
        self.root.bind("<Escape>", lambda _e: self.root.attributes("-fullscreen", False))

        # Ligne de commande en bas de l'écran.
        prompt_row = tk.Frame(shell, bg=BAR_BG)
        prompt_row.pack(side="bottom", fill="x", pady=(5, 0))
        tk.Label(
            prompt_row, text="[root@sentinelle ~]#" if IS_HACKER else "Console  ›", bg=BAR_BG, fg=BAR_FG,
            font=(MONO, 11, "bold"),
        ).pack(side="left", padx=(8, 6), pady=3)
        self.command_entry = tk.Entry(
            prompt_row, bg=BAR_BG, fg=BAR_FG, insertbackground=BAR_FG, insertwidth=9,
            relief="flat", font=(MONO, 11, "bold"),
            selectbackground=BG, selectforeground=TEXT,
        )
        self.command_entry.pack(side="left", fill="x", expand=True)
        self.command_entry.bind("<Return>", self._run_command)
        self.command_entry.focus_set()

        self.details = tk.StringVar(value="Aucun élément signalé.")
        tk.Label(
            shell, textvariable=self.details, bg=BG, fg=MUTED, anchor="w",
            font=(MONO, 8), height=1, width=1,
        ).pack(side="bottom", fill="x")

        self.notebook = ttk.Notebook(shell)
        self.notebook.pack(fill="both", expand=True)
        scan_tab = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(scan_tab, text="1:scan" if IS_HACKER else "Analyse")

        top = tk.Frame(scan_tab, bg=BG)
        top.pack(fill="x", pady=(4, 0))
        scan_pane = self._pane(top, "scan")
        scan_pane.master.pack(side="left", fill="both", expand=True)
        info_pane = self._pane(top, "sysinfo")
        info_pane.master.pack(side="left", fill="y", padx=(6, 0))
        info_pane.master.configure(bg=BAR_BG)
        info_pane.configure(bg=BAR_BG)
        self.metric_labels = [
            self._metric_card(info_pane, label, value, color)
            for label, value, color in (
                ("état", "Prêt", ACCENT),
                ("fichiers", "—", TEXT),
                ("alertes", "—", WARNING),
            )
        ]
        for line in (
            f"os      : {platform.system()} {platform.release()}"[:30],
            f"python  : {platform.python_version()}",
            f"coeurs  : {os.cpu_count()}",
            "shell   : sentinelle 0.9",
        ):
            tk.Label(
                info_pane, text=line, bg=BAR_BG, fg=BAR_FG, font=(MONO, 9),
            ).pack(anchor="w")

        modes = tk.Frame(scan_pane, bg=BG)
        modes.pack(fill="x", pady=(0, 5))
        self.mode_buttons = []
        for column, (label, command) in enumerate((
            ("./scan --full", self._start_full_scan),
            ("./scan --quick", self._start_quick_scan),
            ("./scan --live", self._start_active_scan),
            ("./defender", self._start_defender),
        )):
            button = self._button(modes, label, command)
            background = ACCENT if column == 0 else BTN_BG
            foreground = "#000000" if column == 0 else BTN_FG
            button.configure(
                bg=background, fg=foreground, activebackground=BG, activeforeground=TEXT,
                font=(MONO, 12, "bold"), pady=7,
            )
            self._invert_on_hover(button, background, foreground)
            button.grid(row=0, column=column, sticky="ew", padx=(0, 6))
            modes.columnconfigure(column, weight=1)
            self.mode_buttons.append(button)

        shortcuts = tk.Frame(scan_pane, bg=BG)
        shortcuts.pack(fill="x", pady=(0, 5))
        for column, (label, command) in enumerate((
            ("protection en direct", lambda: self.open_tab("protection")),
            ("autopilote IA", lambda: self.open_tab("ia")),
            ("processus", lambda: self.open_tab("processus")),
            ("démarrage", lambda: self.open_tab("démarrage")),
            ("audit", lambda: self.open_tab("système")),
        )):
            button = self._button(shortcuts, label, command, ACCENT if IS_HACKER else TEXT)
            button.grid(row=0, column=column, sticky="ew", padx=(0, 6))
            shortcuts.columnconfigure(column, weight=1)

        controls = tk.Frame(scan_pane, bg=BG)
        controls.pack(fill="x")
        self.path_label = tk.Label(
            controls, textvariable=self.selected_directory, bg=PANEL_ALT, fg=TEXT,
            anchor="w", padx=8, font=(MONO, 9), width=1,
        )
        self.path_label.pack(side="left", fill="both", expand=True)
        self.choose_button = self._button(controls, "cd dossier", self._choose_directory)
        self.choose_files_button = self._button(controls, "open fichiers", self._choose_files)
        self.scan_button = self._button(controls, "exec", self._start_scan)
        self.cancel_button = self._button(controls, "kill", self._cancel_scan, DANGER)
        self.pause_button = self._button(controls, "Pause", self._toggle_pause, WARNING)
        for button in (
            self.choose_button, self.choose_files_button, self.scan_button,
            self.cancel_button, self.pause_button,
        ):
            button.pack(side="left", padx=(6, 0))
        self.cancel_button.configure(state="disabled")
        self.pause_button.configure(state="disabled")

        options = tk.Frame(scan_pane, bg=BG)
        options.pack(fill="x", pady=(5, 0))
        toggles = []
        for text, variable in (
            ("--zip", self.scan_archives),
            ("--amsi", self.scan_amsi),
            ("--cache", self.use_cache),
        ):
            toggle = tk.Checkbutton(
                options, text=text, variable=variable,
                command=self._mark_custom_profile, bg=BG, fg=TEXT,
                activebackground=HOVER, activeforeground=TEXT, selectcolor=BG,
                font=(MONO, 9),
            )
            toggle.pack(side="left", padx=(0, 10))
            toggles.append(toggle)
        self.archive_toggle, self.amsi_toggle, self.cache_toggle = toggles
        selectors = []
        for text, variable, values, width, callback in (
            ("--workers", self.worker_count, ("Auto", "1", "2", "4", "8", "16"),
             5, self._mark_custom_profile),
            ("--profil", self.profile_name,
             ("Rapide", "Équilibré", "Approfondi", "Personnalisé"),
             13, self._apply_profile_selection),
        ):
            tk.Label(options, text=text, bg=BG, fg=MUTED, font=(MONO, 9)).pack(
                side="left", padx=(6, 4)
            )
            selector = ttk.Combobox(
                options, textvariable=variable, values=values, width=width,
                state="readonly", font=(MONO, 9),
            )
            selector.pack(side="left")
            selector.bind("<<ComboboxSelected>>", callback)
            selectors.append(selector)
        self.worker_selector, self.profile_selector = selectors

        actions = tk.Frame(scan_pane, bg=BG)
        actions.pack(fill="x", pady=(5, 0))
        self.tools_button = tk.Menubutton(
            actions, text="[ outils ▾ ]", bg=BG, fg=ACCENT,
            activebackground=HOVER, activeforeground=TEXT, relief="flat",
            cursor="hand2", font=(MONO, 9, "bold"),
        )
        self.tools_menu = tk.Menu(
            self.tools_button, tearoff=False, bg=BG, fg=TEXT,
            activebackground=HOVER, activeforeground=TEXT, font=(MONO, 9),
        )
        for label, command in (
            ("Mettre à jour les signatures (Internet)…", self._update_signatures_online),
            ("Surveillance périodique…", self._show_folder_monitor),
            ("Planifier une analyse…", self._show_scheduler),
            ("Supprimer l'analyse planifiée", self._remove_scheduler),
            (None, None),
            ("Processus et démarrage…", self._show_inventory),
            ("Journal local…", self._show_audit_log),
            ("Diagnostic système…", self._show_diagnostics),
            ("Vérifier la signature du fichier sélectionné", self._verify_selected_signature),
        ):
            if label is None:
                self.tools_menu.add_separator()
            else:
                self.tools_menu.add_command(label=label, command=command)
        self.tools_button.configure(menu=self.tools_menu)
        self.tools_button.pack(side="left")
        self.signature_button = self._button(actions, "signatures", self._choose_signatures)
        self.import_signatures_button = self._button(actions, "import", self._import_signatures)
        self.rules_button = self._button(actions, "règles", self._choose_rules)
        self.exclusion_button = self._button(actions, "exclusions", self._show_exclusions)
        for button in (
            self.signature_button, self.import_signatures_button,
            self.rules_button, self.exclusion_button,
        ):
            button.pack(side="left", padx=(6, 0))

        self.progress = TerminalProgress(scan_tab, bg=BG, fg=TEXT, font=(MONO, 11, "bold"))
        self.progress.pack(fill="x", pady=(5, 0))
        tk.Label(
            scan_tab, textvariable=self.stats, bg=BG, fg=MUTED, anchor="w",
            font=(MONO, 9), width=1,
        ).pack(fill="x")

        log_pane = self._pane(scan_tab, "journalctl -f")
        log_pane.master.pack(fill="x", pady=(3, 5))
        self.console = Console(
            log_pane,
            {"time": MUTED, "ok": TEXT, "warn": WARNING, "error": DANGER,
             "info": ACCENT},
            height=7, bg=BG, fg=TEXT, font=(MONO, 9), highlightthickness=0,
        )
        self.console.pack(fill="x")
        self.console.log("Session ouverte. Tape « help » puis Entrée.", "ok")

        results = self._pane(scan_tab, "résultats")
        results.master.pack(fill="both", expand=True)
        result_actions = tk.Frame(results, bg=BG)
        result_actions.pack(fill="x", pady=(0, 4))
        self._button(result_actions, "historique", self._show_history).pack(side="left")
        self.isolate_button = self._button(
            result_actions, "neutraliser la sélection", self._quarantine_selected, DANGER
        )
        self.isolate_button.configure(state="disabled")
        self.export_button = self._button(result_actions, "export json", self._export_report)
        self.export_button.configure(state="disabled")
        for button in (
            self.isolate_button,
            self._button(result_actions, "neutraliser les alertes élevées",
                         self._quarantine_dangerous, DANGER),
            self._button(result_actions, "quarantaine",
                         lambda: self.open_tab("quarantaine")),
            self.export_button,
        ):
            button.pack(side="left", padx=(6, 0))
        tk.Label(result_actions, text="grep", bg=BG, fg=MUTED, font=(MONO, 9)).pack(
            side="left", padx=(14, 4)
        )
        self.filter_entry = ttk.Entry(
            result_actions, textvariable=self.filter_query, width=14, font=(MONO, 9)
        )
        self.filter_entry.pack(side="left", fill="x", expand=True)
        self.filter_entry.bind("<KeyRelease>", self._apply_finding_filters)
        filters = []
        for variable, values, width in (
            (self.filter_severity,
             ("Tous", "Critique", "Élevée", "Moyenne", "Information"), 11),
            (self.filter_layer, ("Toutes",), 18),
        ):
            selector = ttk.Combobox(
                result_actions, textvariable=variable, values=values, width=width,
                state="readonly", font=(MONO, 9),
            )
            selector.pack(side="left", padx=(6, 0))
            selector.bind("<<ComboboxSelected>>", self._apply_finding_filters)
            filters.append(selector)
        self.severity_filter, self.layer_filter = filters

        table_frame = tk.Frame(results, bg=BG)
        table_frame.pack(fill="both", expand=True)
        self.table = ttk.Treeview(
            table_frame,
            columns=("category", "layer", "score", "severity", "file", "reason"),
            show="headings", selectmode="browse", height=4,
        )
        for key, title, width, stretch in (
            ("category", "CATÉGORIE", 160, False),
            ("layer", "COUCHE", 170, False),
            ("score", "SCORE", 70, False),
            ("severity", "NIVEAU", 90, False),
            ("file", "FICHIER", 200, True),
            ("reason", "DÉTAIL", 360, True),
        ):
            self.table.heading(key, text=title)
            self.table.column(key, width=width, minwidth=50, stretch=stretch)
        self.table.tag_configure("Critique", background=DANGER if not IS_HACKER else TEXT, foreground="#000000")
        self.table.tag_configure("Élevée", background=ACCENT, foreground="#000000")
        self.table.tag_configure("Moyenne", foreground=MUTED)
        scrollbar = ttk.Scrollbar(
            table_frame, orient="vertical", command=self.table.yview
        )
        self.table.configure(yscrollcommand=scrollbar.set)
        self.table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.table.bind("<<TreeviewSelect>>", self._show_finding_details)

        self.theme = {
            "BG": BG, "PANEL_ALT": PANEL_ALT, "TEXT": TEXT, "MUTED": MUTED,
            "ACCENT": ACCENT, "HOVER": HOVER, "MONO": MONO, "IS_HACKER": IS_HACKER,
        }
        for number, tab_class in enumerate(TAB_CLASSES, start=2):
            tab = tab_class(self.notebook, self)
            self.tabs[tab_class.title] = tab
            self.notebook.add(tab, text=f"{number}:{tab_class.title}" if IS_HACKER else tab_class.title.capitalize())
        self.notebook.bind("<<NotebookTabChanged>>", self._tab_changed)
        for number in range(1, len(TAB_CLASSES) + 2):
            self.root.bind(
                f"<Control-Key-{number}>",
                lambda _e, index=number - 1: self.notebook.select(index),
            )

    @staticmethod
    def _pane(parent: tk.Widget, title: str) -> tk.Frame:
        """Panneau encadré avec un titre ; renvoie la zone de contenu."""
        border = tk.Frame(parent, bg=BG, highlightthickness=1, highlightbackground=BORDER)
        tk.Label(
            border, text=f" ▓▒░ {title.upper()} " if IS_HACKER else f"  {PANE_TITLES.get(title.lower(), title.capitalize())}",
            bg=ACCENT if IS_HACKER else PANEL, fg=BG if IS_HACKER else TEXT, anchor="w",
            font=(MONO, 9, "bold") if IS_HACKER else (MONO, 11, "bold"), pady=0 if IS_HACKER else 6,
        ).pack(fill="x")
        body = tk.Frame(border, bg=BG)
        body.pack(fill="both", expand=True, padx=8, pady=5)
        return body

    @staticmethod
    def _button(
        parent: tk.Widget, text: str, command, color: str = TEXT
    ) -> tk.Button:
        label = themes.label(text, THEME)
        if IS_HACKER:
            button = tk.Button(
                parent, text=label, command=command, bg=PANEL_ALT, fg=color,
                activebackground=color, activeforeground=BG, disabledforeground=DISABLED,
                relief="flat", borderwidth=0, padx=4, pady=3, cursor="hand2",
                font=(MONO, 9, "bold"), highlightthickness=0,
            )
            SentinelleApp._invert_on_hover(button, PANEL_ALT, color)
            return button
        accent = color == ACCENT
        base = ACCENT if accent else BTN_BG
        fore = "#000000" if accent else (color if color not in (TEXT, BG) else BTN_FG)
        button = tk.Button(
            parent, text=label, command=command, bg=base, fg=fore, activebackground=HOVER, activeforeground=TEXT,
            disabledforeground=DISABLED, relief="flat", borderwidth=0, padx=12, pady=6, cursor="hand2",
            font=(MONO, 9), highlightthickness=1, highlightbackground=BORDER, highlightcolor=BORDER,
        )
        button.bind("<Enter>", lambda _e: str(button.cget("state")) != "disabled" and button.configure(bg=HOVER if not accent else "#7fd7ff"))
        button.bind("<Leave>", lambda _e: button.configure(bg=base))
        return button

    @staticmethod
    def _invert_on_hover(button: tk.Button, background: str, foreground: str) -> None:
        def enter(_event: tk.Event) -> None:
            if str(button.cget("state")) != "disabled":
                button.configure(bg=foreground, fg=background)

        def leave(_event: tk.Event) -> None:
            button.configure(bg=background, fg=foreground)

        button.bind("<Enter>", enter)
        button.bind("<Leave>", leave)

    @staticmethod
    def _metric_card(
        parent: tk.Widget, label: str, value: str, color: str
    ) -> tk.Label:
        """Compteur noir sur fond blanc ; les chiffres sont affichés en grand."""
        big = label != "état"
        row = tk.Frame(parent, bg=BAR_BG)
        row.pack(anchor="w", fill="x")
        tk.Label(
            row, text=f"{label.upper():<9}", bg=BAR_BG, fg=BAR_FG, font=(MONO, 9, "bold"),
        ).pack(side="left")
        value_label = tk.Label(
            row, text=value, bg=BAR_BG, fg=SEL_FG,
            font=(MONO, 20 if big else 9, "bold"), width=10 if big else 22,
            anchor="w", pady=0,
        )
        value_label.pack(side="left")
        return value_label

    def _toggle_fullscreen(self, _event: tk.Event | None = None) -> None:
        self.root.attributes("-fullscreen", not self.root.attributes("-fullscreen"))

    def _tick_clock(self) -> None:
        self.clock.set(datetime.now().strftime("%a %d/%m  %H:%M:%S"))
        self.root.after(1000, self._tick_clock)

    COMMANDS = (
        ("scan --full", "analyser tout le PC"),
        ("scan --quick", "analyse rapide"),
        ("scan --live", "programmes actifs et démarrage"),
        ("defender", "lancer Microsoft Defender"),
        ("scan --usb", "analyser les clés USB"),
        ("scan --recent", "fichiers modifiés depuis 7 jours"),
        ("netstat", "connexions réseau par programme"),
        ("status", "état de Defender et du pare-feu"),
        ("hosts", "redirections du fichier hosts"),
        ("hash", "empreintes d'un fichier"),
        ("baseline / verify", "mémoriser un dossier puis voir les changements"),
        ("report", "exporter les résultats en HTML"),
        ("passgen / passcheck", "créer ou évaluer un mot de passe"),
        ("bigfiles / doublons", "plus gros fichiers ou copies identiques"),
        ("disks", "espace libre des disques"),
        ("ports / wifi", "ports en écoute, état du Wi-Fi"),
        ("updates", "mises à jour Windows installées"),
        ("block", "ajouter un fichier à ta liste noire"),
        ("pause / kill", "suspendre ou arrêter l'analyse"),
        ("history / quarantine", "ouvrir ces fenêtres"),
        (", ".join(("scan", "protection", "ia", "processus", "démarrage")),
         "ouvrir un onglet (aussi Ctrl+1 à Ctrl+9)"),
        ("réseau / système / outils", "autres onglets"),
        ("clear", "vider le journal"),
        ("matrix", "activer / couper la pluie de code"),
        ("F11", "plein écran (Échap pour sortir)"),
        ("exit", "fermer Sentinelle"),
    )

    def _run_command(self, _event: tk.Event | None = None) -> None:
        command = " ".join(self.command_entry.get().lower().split())
        self.command_entry.delete(0, "end")
        if not command:
            return
        self.console.log(f"# {command}")
        busy = str(self.scan_button.cget("state")) == "disabled"
        scans = {
            "scan --full": self._start_full_scan,
            "scan --quick": self._start_quick_scan,
            "scan --live": self._start_active_scan,
            "defender": self._start_defender,
            "scan --usb": self._start_usb_scan,
            "scan --recent": self._start_recent_scan,
            "netstat": self._tool_netstat,
            "status": self._tool_status,
            "hosts": self._tool_hosts,
            "hash": self._tool_hash,
            "baseline": self._tool_baseline,
            "verify": self._tool_verify,
            "report": self._tool_report,
            "passgen": self._tool_passgen,
            "passcheck": self._tool_passcheck,
            "bigfiles": self._tool_bigfiles,
            "doublons": self._tool_duplicates,
            "disks": self._tool_disks,
            "ports": self._tool_ports,
            "wifi": self._tool_wifi,
            "updates": self._tool_updates,
            "block": self._tool_block,
        }
        actions = {
            "history": self._show_history,
            "quarantine": lambda: self.open_tab("quarantaine"),
            "exit": self._close_app,
        }
        if command == "help":
            for name, description in self.COMMANDS:
                self.console.log(f"{name} : {description}", "ok")
        elif command == "scan" or command in self.tabs:
            self.open_tab(command)
        elif command in scans:
            if busy:
                self.console.log("Une tâche est déjà en cours.", "warn")
            else:
                scans[command]()
        elif command in ("pause", "kill"):
            if self.cancel_event is None:
                self.console.log("Aucune analyse en cours.", "warn")
            elif command == "pause":
                self._toggle_pause()
            else:
                self._cancel_scan()
        elif command == "matrix":
            state = "activée" if self.banner.toggle() else "coupée"
            self.console.log(f"Pluie de code {state}.", "ok")
        elif command == "clear":
            self.console.clear()
        elif command in actions:
            actions[command]()
        else:
            self.console.log(f"bash: {command}: command not found", "error")

    def open_tab(self, name: str) -> None:
        self.notebook.select(self.tabs.get(name, 0))

    def _tab_changed(self, _event: tk.Event | None = None) -> None:
        current = self.notebook.nametowidget(self.notebook.select())
        # La liste se charge à la première visite ; « actualiser » la relit.
        if current in self.tabs.values() and not getattr(current, "visited", False):
            current.visited = True
            if os.name == "nt" and current.title in (
                "processus", "démarrage", "réseau", "quarantaine"
            ):
                current.on_show()

    @property
    def exclusions(self) -> tuple:
        try:
            return tuple(self.history_store.exclusions())
        except (OSError, sqlite3.Error):
            return ()

    def run_async(self, work, done, failed) -> None:
        """Lance « work » hors de l'interface ; le résultat revient par la file."""
        def run() -> None:
            try:
                result = work()
            except Exception as error:  # toute panne doit être affichée
                self.messages.put(("callback", (failed, str(error))))
            else:
                self.messages.put(("callback", (done, result)))

        threading.Thread(target=run, daemon=True).start()

    def post_guard_event(self, event) -> None:
        self.messages.put(("guard", event))

    def post_report(self, entry) -> None:
        self.messages.put(("report", entry))
        if self.notifier is not None:
            notice = self.notice_policy.consider(entry)
            if notice is not None:
                self.messages.put(("notify", notice))

    def _patrol_scan(self, paths, deep: bool) -> list:
        result = scan_paths(
            paths, scan_amsi=os.name == "nt", use_cache=True, workers=2,
            signature_file=self.signature_file, rules_file=self.rules_file,
            exclusions=self.exclusions, cancel_event=self.autopilot.stop_event,
        )
        return list(result.findings)

    def _patrol_targets(self) -> list[Path]:
        roots = quick_scan_targets()
        return [*active_targets(), *toolbox.recent_files(roots, days=2)]

    def _start_autopilot(self) -> None:
        if os.name != "nt":
            self.autopilot.on_report(self.autopilot_entry(
                "info", "autopilote", "-", "indisponible hors Windows"))
            return
        protection = self.tabs["protection"]
        if protection.guard is None:
            protection.toggle()
        from linuxsys import default_backend
        import analysis_tools

        self.autopilot.start(
            default_backend(), connections=analysis_tools.established_connections,
            defender_ok=analysis_tools.defender_realtime_enabled,
        )

    @staticmethod
    def autopilot_entry(kind, action, target, detail):
        from autopilot import Entry

        return Entry(datetime.now().strftime("%H:%M:%S"), kind, action, target, detail)

    def set_guard_state(self, active: bool) -> None:
        self.mode_text.set(
            (f"  tty1  |  protection en direct : {'ACTIVE' if active else 'arrêtée'}" if IS_HACKER else f"  Protection en temps réel : {'activée' if active else 'désactivée'}")
        )

    def scan_from_tab(self, paths: tuple[Path, ...], name: str) -> None:
        if str(self.scan_button.cget("state")) == "disabled":
            self.console.log("Une tâche est déjà en cours.", "warn")
        else:
            self._start_scan(paths, name)
        self.notebook.select(0)

    def _mark_custom_profile(self, _event: tk.Event | None = None) -> None:
        if self.profile_name.get() != "Personnalisé":
            self.profile_name.set("Personnalisé")
        self._save_preferences()

    def _apply_profile_selection(self, _event: tk.Event | None = None) -> None:
        selected = self.profile_name.get()
        if selected != "Personnalisé":
            try:
                preferences = profile_preferences(selected)
            except ValueError as error:
                messagebox.showerror("Profil invalide", str(error), parent=self.root)
                return
            self.scan_archives.set(preferences.scan_archives)
            self.scan_amsi.set(preferences.scan_amsi)
            self.use_cache.set(preferences.use_cache)
        self._save_preferences()

    def _save_preferences(self) -> bool:
        workers = self.worker_count.get()
        preferences = AppPreferences(
            profile=self.profile_name.get(),
            scan_archives=self.scan_archives.get(),
            scan_amsi=self.scan_amsi.get(),
            use_cache=self.use_cache.get(),
            workers=None if workers == "Auto" else int(workers),
            signature_file=(
                ""
                if Path(self.signature_file) == Path(SIGNATURE_FILE)
                else self.signature_file
            ),
            rules_file=(
                ""
                if Path(self.rules_file) == Path(RULES_FILE)
                else self.rules_file
            ),
        )
        try:
            self.settings_store.save(preferences)
        except (OSError, ValueError) as error:
            messagebox.showerror(
                "Réglages non enregistrés", str(error), parent=self.root
            )
            return False
        return True

    def _choose_directory(self) -> None:
        directory = filedialog.askdirectory(title="Choisir un dossier à analyser")
        if directory:
            self.selected_directory.set(directory)
            self.selected_paths = (Path(directory),)

    def _choose_files(self) -> None:
        files = filedialog.askopenfilenames(
            title="Choisir un ou plusieurs fichiers à analyser",
            filetypes=(("Tous les fichiers", "*.*"),),
        )
        if files:
            self.selected_paths = tuple(Path(path) for path in files)
            first = Path(files[0])
            self.selected_directory.set(
                str(first)
                if len(files) == 1
                else f"{len(files)} fichiers sélectionnés · {first.parent}"
            )

    def _choose_signatures(self) -> None:
        path = filedialog.askopenfilename(
            title="Choisir une base de signatures SHA-256",
            initialdir=str(Path(self.signature_file).parent),
            filetypes=(("Base JSON", "*.json"), ("Tous les fichiers", "*.*")),
        )
        if not path:
            return
        try:
            count = len(load_signatures(path))
        except (OSError, ValueError) as error:
            messagebox.showerror("Base de signatures invalide", str(error), parent=self.root)
            return
        self.signature_file = path
        self._save_preferences()
        self.status.set(f"{count} signatures chargées")

    def _choose_rules(self) -> None:
        path = filedialog.askopenfilename(
            title="Choisir un fichier de règles locales",
            initialdir=str(Path(self.rules_file).parent),
            filetypes=(("Règles JSON", "*.json"), ("Tous les fichiers", "*.*")),
        )
        if not path:
            return
        try:
            count = len(load_local_rules(path))
        except (OSError, TypeError, ValueError) as error:
            messagebox.showerror("Règles locales invalides", str(error), parent=self.root)
            return
        self.rules_file = path
        self._save_preferences()
        self.status.set(f"{count} règles locales chargées")

    def _import_signatures(self) -> None:
        source = filedialog.askopenfilename(
            title="Importer une base de signatures hors ligne",
            filetypes=(("Base JSON", "*.json"), ("Tous les fichiers", "*.*")),
        )
        if not source:
            return
        expected_sha256 = simpledialog.askstring(
            "Vérifier l'empreinte",
            "Saisis le SHA-256 complet de la base, obtenu séparément depuis une source de confiance.",
            parent=self.root,
        )
        if expected_sha256 is None:
            return
        try:
            path, count = import_signature_database(source, expected_sha256)
        except (OSError, ValueError) as error:
            messagebox.showerror("Import refusé", str(error), parent=self.root)
            return
        self.signature_file = str(path)
        self._save_preferences()
        self._record_audit(
            "signatures",
            f"Import hors ligne de {count} signatures avec empreinte vérifiée.",
            str(path),
        )
        messagebox.showinfo(
            "Import terminé",
            f"{count} signatures importées.\n"
            "L'empreinte confirme l'intégrité uniquement si elle provient d'une source fiable.",
            parent=self.root,
        )

    def _record_audit(
        self, category: str, summary: str, subject: str | None = None
    ) -> None:
        if self.audit_log is None:
            self.details.set(f"Journal indisponible : {self.audit_error or 'erreur inconnue'}")
            return
        try:
            self.audit_log.record(category, summary, subject)
        except (OSError, sqlite3.Error, ValueError) as error:
            self.details.set(f"Événement non journalisé : {error}")

    def _show_folder_monitor(self) -> None:
        if self.folder_monitor is not None and self.folder_monitor.is_running:
            self.folder_monitor.stop()
            self.folder_monitor = None
            self.status.set("Arrêt de la surveillance demandé")
            return
        directory = filedialog.askdirectory(
            title="Choisir le dossier à surveiller périodiquement"
        )
        if not directory:
            return
        scan_existing = messagebox.askyesnocancel(
            "Analyse initiale",
            "Analyser maintenant les fichiers déjà présents dans le dossier ?\n\n"
            "Choisis Non pour ne vérifier que les changements futurs.",
            parent=self.root,
        )
        if scan_existing is None:
            return
        try:
            exclusions = self.history_store.exclusions()
        except (OSError, sqlite3.Error) as error:
            messagebox.showerror(
                "Exclusions indisponibles", str(error), parent=self.root
            )
            return
        try:
            monitor = FolderMonitor(
                directory,
                on_result=lambda result: self.messages.put(
                    ("monitor_result", result)
                ),
                on_status=lambda status: self.messages.put(
                    ("monitor_status", status)
                ),
                on_changes=lambda changes: self.messages.put(
                    ("monitor_changes", changes)
                ),
                scan_archives=self.scan_archives.get(),
                scan_amsi=self.scan_amsi.get(),
                signature_file=self.signature_file,
                rules_file=self.rules_file,
                exclusions=exclusions,
                scan_existing=scan_existing,
            )
            monitor.start()
        except (OSError, ValueError, RuntimeError) as error:
            messagebox.showerror(
                "Surveillance indisponible", str(error), parent=self.root
            )
            return
        self.folder_monitor = monitor
        self._record_audit("surveillance", "Surveillance périodique activée.", directory)
        messagebox.showinfo(
            "Surveillance périodique",
            "Le dossier est contrôlé toutes les 30 secondes. "
            "Il s'agit d'une surveillance en espace utilisateur, pas d'un blocage avant exécution.",
            parent=self.root,
        )

    def _show_scheduler(self) -> None:
        directory = filedialog.askdirectory(
            title="Choisir le dossier de l'analyse quotidienne"
        )
        if not directory:
            return
        start_time = simpledialog.askstring(
            "Planifier l'analyse",
            "Heure de début (format 24 h HH:MM) :",
            initialvalue="02:00",
            parent=self.root,
        )
        if start_time is None:
            return
        try:
            output = create_daily_scan(directory, start_time.strip())
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            messagebox.showerror(
                "Planification impossible", str(error), parent=self.root
            )
            return
        self._record_audit(
            "planification", f"Analyse quotidienne planifiée à {start_time}.", directory
        )
        self.status.set("Analyse quotidienne planifiée")
        if output:
            self.details.set(output)
        messagebox.showinfo(
            "Analyse planifiée",
            "La tâche quotidienne a été créée dans le Planificateur de tâches.",
            parent=self.root,
        )

    def _remove_scheduler(self) -> None:
        if not messagebox.askyesno(
            "Supprimer la tâche",
            "Supprimer la tâche quotidienne Sentinelle ?",
            parent=self.root,
        ):
            return
        try:
            output = remove_daily_scan()
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            messagebox.showerror("Suppression impossible", str(error), parent=self.root)
            return
        self._record_audit("planification", "Tâche quotidienne supprimée.")
        self.status.set("Analyse planifiée supprimée")
        if output:
            self.details.set(output)

    def _show_inventory(self) -> None:
        window = tk.Toplevel(self.root)
        window.title("Processus et démarrage")
        window.geometry("760x420")
        window.configure(bg=BG)
        window.transient(self.root)
        tk.Label(
            window,
            text="Lecture seule : processus, entrées Run/RunOnce et dossiers Startup.",
            bg=BG,
            fg=MUTED,
            font=(MONO, 9),
        ).pack(anchor="w", padx=12, pady=10)
        tk.Label(
            window, text="Collecte des informations…", bg=BG, fg=TEXT
        ).pack(anchor="w", padx=12, pady=8)

        def collect() -> None:
            try:
                result = collect_inventory()
                self.messages.put(("inventory_complete", (window, result, None)))
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                self.messages.put(("inventory_complete", (window, None, str(error))))

        threading.Thread(
            target=collect, daemon=True, name="sentinelle-inventory"
        ).start()

    def _finish_inventory(self, payload: object) -> None:
        if not isinstance(payload, tuple) or len(payload) != 3:
            return
        window, result, error = payload
        if not isinstance(window, tk.Toplevel) or not window.winfo_exists():
            return
        if error is not None:
            messagebox.showerror("Inventaire impossible", str(error), parent=window)
            window.destroy()
            return
        wait_label = next(
            (
                child
                for child in window.winfo_children()
                if isinstance(child, tk.Label)
                and child.cget("text") == "Collecte des informations…"
            ),
            None,
        )
        if wait_label is not None:
            wait_label.destroy()
        if not isinstance(result, InventoryResult):
            messagebox.showerror(
                "Inventaire impossible",
                "La réponse de l'inventaire est invalide.",
                parent=window,
            )
            window.destroy()
            return
        table_frame = tk.Frame(window, bg=BG)
        table_frame.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        table = ttk.Treeview(
            table_frame,
            columns=("kind", "name", "location", "details"),
            show="headings",
        )
        for column, heading, width in (
            ("kind", "TYPE", 150),
            ("name", "NOM", 160),
            ("location", "EMPLACEMENT", 180),
            ("details", "DÉTAILS", 250),
        ):
            table.heading(column, text=heading)
            table.column(column, width=width, minwidth=80)
        table.pack(side="left", fill="both", expand=True)
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=table.yview)
        scrollbar.pack(side="right", fill="y")
        table.configure(yscrollcommand=scrollbar.set)
        for item in result.items:
            table.insert(
                "",
                "end",
                values=(item.kind, item.name, item.location, item.details),
            )
        if result.errors:
            tk.Label(
                window,
                text="; ".join(result.errors),
                bg=BG,
                fg=WARNING,
                justify="left",
                wraplength=720,
            ).pack(fill="x", padx=12, pady=(0, 8))

    def _show_diagnostics(self) -> None:
        diagnostics = collect_diagnostics()
        window = tk.Toplevel(self.root)
        window.title("Diagnostic système")
        window.geometry("700x340")
        window.configure(bg=BG)
        window.transient(self.root)
        table = ttk.Treeview(
            window, columns=("name", "status", "detail"), show="headings"
        )
        for column, heading, width in (
            ("name", "CAPACITÉ", 150),
            ("status", "ÉTAT", 120),
            ("detail", "DÉTAIL", 400),
        ):
            table.heading(column, text=heading)
            table.column(column, width=width, minwidth=80)
        table.pack(fill="both", expand=True, padx=12, pady=12)
        for diagnostic in diagnostics:
            table.insert(
                "",
                "end",
                values=(diagnostic.name, diagnostic.status, diagnostic.detail),
            )

    def _show_audit_log(self) -> None:
        if self.audit_log is None:
            messagebox.showerror(
                "Journal indisponible",
                self.audit_error or "Le journal local n'a pas pu être ouvert.",
                parent=self.root,
            )
            return
        try:
            events = self.audit_log.recent()
        except (OSError, sqlite3.Error, ValueError) as error:
            messagebox.showerror("Journal illisible", str(error), parent=self.root)
            return
        window = tk.Toplevel(self.root)
        window.title("Journal local")
        window.geometry("820x420")
        window.configure(bg=BG)
        window.transient(self.root)
        table = ttk.Treeview(
            window,
            columns=("date", "category", "summary", "subject"),
            show="headings",
        )
        for column, heading, width in (
            ("date", "DATE UTC", 165),
            ("category", "CATÉGORIE", 120),
            ("summary", "ÉVÉNEMENT", 290),
            ("subject", "SUJET", 230),
        ):
            table.heading(column, text=heading)
            table.column(column, width=width, minwidth=80)
        table.pack(fill="both", expand=True, padx=12, pady=12)
        for event in events:
            table.insert(
                "",
                "end",
                values=(
                    event.created_at,
                    event.category,
                    event.summary,
                    event.subject or "",
                ),
            )

    def _verify_selected_signature(self) -> None:
        selection = self.table.selection()
        if not selection:
            messagebox.showinfo(
                "Authenticode",
                "Sélectionne d'abord un fichier dans la liste des résultats.",
                parent=self.root,
            )
            return
        try:
            finding = self.last_findings[int(selection[0])]
        except (ValueError, IndexError):
            return
        if is_archive_member(finding.path):
            messagebox.showwarning(
                "Authenticode",
                "Un membre d'archive n'est pas un fichier autonome.",
                parent=self.root,
            )
            return
        self.status.set("Vérification Authenticode…")

        def verify() -> None:
            try:
                result = verify_authenticode(finding.path)
                self.messages.put(("authenticode_complete", (result, None)))
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                self.messages.put(("authenticode_complete", (None, str(error))))

        threading.Thread(
            target=verify, daemon=True, name="sentinelle-authenticode"
        ).start()

    def _finish_authenticode(self, payload: object) -> None:
        if not isinstance(payload, tuple) or len(payload) != 2:
            return
        result, error = payload
        if error is not None:
            messagebox.showerror("Authenticode indisponible", str(error), parent=self.root)
            return
        if not isinstance(result, AuthenticodeResult):
            messagebox.showerror(
                "Authenticode", "Réponse de vérification invalide.", parent=self.root
            )
            return
        self._record_audit("signature", f"État Authenticode : {result.status}.")
        messagebox.showinfo(
            f"Authenticode : {result.status}",
            f"{result.message}\n\nSignataire : {result.signer or 'Aucun'}\n"
            f"Empreinte : {result.thumbprint or 'Aucune'}\n\n"
            "Une signature valide ne garantit pas qu'un fichier est inoffensif.",
            parent=self.root,
        )

    def _start_scan(
        self,
        paths: tuple[Path, ...] | None = None,
        scan_name: str = "Analyse complète",
    ) -> None:
        if paths is None:
            directory = self.selected_directory.get()
            if self.selected_paths is not None:
                paths = self.selected_paths
            elif directory == "Aucun dossier sélectionné":
                paths = full_scan_targets()
            else:
                paths = (Path(directory),)
        if not paths:
            self.status.set("Aucun dossier rapide disponible")
            return
        try:
            exclusions = self.history_store.exclusions()
        except (OSError, sqlite3.Error) as error:
            messagebox.showerror(
                "Exclusions indisponibles", str(error), parent=self.root
            )
            return
        self._save_preferences()
        self.notebook.select(0)
        self._record_audit(
            "analyse",
            f"{scan_name} démarrée pour {len(paths)} chemin(s).",
            str(paths[0]) if len(paths) == 1 else None,
        )

        for row in self.table.get_children():
            self.table.delete(row)
        self.last_findings = ()
        self.last_result = None
        self.isolate_button.configure(state="disabled")
        self.export_button.configure(state="disabled")
        self.details.set(f"{scan_name} en cours…")
        self.status.set(scan_name)
        self.stats.set("Préparation de l'analyse…")
        self._set_metrics("Analyse…", "—", "—")
        self.progress.start(12)
        self.console.log(f"{scan_name} : démarrage", "info")
        self._set_controls(scanning=True)
        self.cancel_event = threading.Event()
        self.pause_event = threading.Event()
        cancel_event = self.cancel_event
        pause_event = self.pause_event
        scan_archives = self.scan_archives.get()
        scan_amsi = self.scan_amsi.get()
        use_cache = self.use_cache.get()
        workers = (
            None
            if self.worker_count.get() == "Auto"
            else int(self.worker_count.get())
        )
        signature_file = self.signature_file
        rules_file = self.rules_file

        def run() -> None:
            try:
                result = scan_paths(
                    paths,
                    progress_callback=lambda update: self.messages.put(
                        ("progress", update)
                    ),
                    cancel_event=cancel_event,
                    pause_event=pause_event,
                    scan_archives=scan_archives,
                    scan_amsi=scan_amsi,
                    use_cache=use_cache,
                    workers=workers,
                    signature_file=signature_file,
                    rules_file=rules_file,
                    exclusions=exclusions,
                )
                history_error = None
                try:
                    self.history_store.record(result)
                except (OSError, sqlite3.Error) as error:
                    history_error = str(error)
                audit_error = None
                if self.audit_log is not None:
                    try:
                        self.audit_log.record(
                            "analyse",
                            f"{scan_name} terminée : {result.scanned} fichiers, "
                            f"{len(result.findings)} éléments à vérifier, "
                            f"{result.errors} erreurs.",
                            str(result.root),
                        )
                    except (OSError, sqlite3.Error, ValueError) as error:
                        audit_error = str(error)
                elif self.audit_error is not None:
                    audit_error = self.audit_error
                self.messages.put(("complete", result))
                if history_error is not None:
                    self.messages.put(("history_error", history_error))
                if audit_error is not None:
                    self.messages.put(("audit_error", audit_error))
            except (OSError, ValueError) as error:
                self.messages.put(("error", str(error)))

        threading.Thread(
            target=run, daemon=True, name="sentinelle-scan"
        ).start()

    def _start_quick_scan(self) -> None:
        self._start_scan(quick_scan_targets(), "Analyse rapide")

    def _start_usb_scan(self) -> None:
        try:
            drives = toolbox.removable_drives()
        except OSError as error:
            self.console.log(str(error), "warn")
            messagebox.showinfo("Clés USB", str(error), parent=self.root)
            return
        self._start_scan(drives, "Analyse des clés USB")

    def _start_recent_scan(self) -> None:
        roots = quick_scan_targets()
        self._run_background(
            "recent_files", "Recherche des fichiers récents…",
            lambda: toolbox.recent_files(roots),
        )

    def _tool(self, title: str, work) -> None:
        self._run_background(
            "tool_result", f"{title}…", lambda: (title, work())
        )

    def _tool_netstat(self) -> None:
        self._tool("Connexions réseau", toolbox.network_connections)

    def _tool_status(self) -> None:
        self._tool("État de sécurité", toolbox.security_status)

    def _tool_hosts(self) -> None:
        self._tool("Fichier hosts", toolbox.check_hosts)

    def _tool_hash(self) -> None:
        path = filedialog.askopenfilename(title="Fichier à identifier")
        if path:
            self._tool("Empreintes", lambda: [path, *(
                f"{name:<7}: {value}"
                for name, value in toolbox.file_hashes(path).items()
            )])

    def _tool_baseline(self) -> None:
        folder = filedialog.askdirectory(title="Dossier à mémoriser")
        if folder:
            self._tool("Référence", lambda: toolbox.create_baseline(folder))

    def _tool_verify(self) -> None:
        folder = filedialog.askdirectory(title="Dossier à comparer")
        if folder:
            self._tool("Changements", lambda: toolbox.verify_baseline(folder))

    def _tool_report(self) -> None:
        if self.last_result is None:
            self.console.log("Lance d'abord une analyse.", "warn")
            return
        path = filedialog.asksaveasfilename(
            title="Enregistrer le rapport", defaultextension=".html",
            filetypes=(("Page HTML", "*.html"),),
        )
        if path:
            try:
                toolbox.html_report(self.last_findings, path)
            except OSError as error:
                self.console.log(str(error), "error")
                return
            self.console.log(f"Rapport enregistré : {path}", "ok")

    def _tool_passgen(self) -> None:
        self._show_output("Mot de passe (non enregistré)", [toolbox.generate_password()],
                          selectable=True)

    def _tool_passcheck(self) -> None:
        password = simpledialog.askstring(
            "Mot de passe", "Mot de passe à évaluer (reste sur ce PC) :",
            show="*", parent=self.root,
        )
        if password:
            self._show_output("Solidité", toolbox.password_strength(password))

    def _folder_tool(self, title: str, function) -> None:
        folder = filedialog.askdirectory(title=title)
        if folder:
            self._tool(title, lambda: function(folder))

    def _tool_bigfiles(self) -> None:
        self._folder_tool("Plus gros fichiers", toolbox.biggest_files)

    def _tool_duplicates(self) -> None:
        self._folder_tool("Doublons", toolbox.duplicate_files)

    def _tool_disks(self) -> None:
        self._tool("Disques", toolbox.disk_usage)

    def _tool_ports(self) -> None:
        self._tool("Ports en écoute", toolbox.listening_ports)

    def _tool_wifi(self) -> None:
        self._tool("Wi-Fi", toolbox.wifi_status)

    def _tool_updates(self) -> None:
        self._tool("Mises à jour", toolbox.installed_updates)

    def _tool_block(self) -> None:
        path = filedialog.askopenfilename(title="Fichier à bloquer")
        if not path or not messagebox.askyesno(
            "Liste noire",
            f"Signaler comme critique tout fichier identique à :\n{path} ?",
            parent=self.root,
        ):
            return
        try:
            target, digest = toolbox.block_file(path, self.signature_file)
        except (OSError, ValueError) as error:
            self.console.log(str(error), "error")
            return
        self.signature_file = str(target)
        self._save_preferences()
        self.console.log(f"Empreinte ajoutée : {digest}", "ok")

    def _show_output(
        self, title: str, lines: list[str], selectable: bool = False
    ) -> None:
        window = tk.Toplevel(self.root)
        window.title(title)
        window.geometry("900x460")
        window.configure(bg=BG)
        text = tk.Text(
            window, bg=BG, fg=TEXT, font=(MONO, 10), relief="flat", wrap="none",
            selectbackground=HOVER,
        )
        scrollbar = ttk.Scrollbar(window, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        text.pack(fill="both", expand=True, padx=10, pady=10)
        text.insert("end", f"[root@sentinelle ~]# {title}\n\n" + "\n".join(lines))
        text.configure(state="disabled")
        if selectable:
            text.tag_add("sel", "3.0", "3.end")
            text.focus_set()

    def _start_full_scan(self) -> None:
        self._start_scan(full_scan_targets(), "Analyse de tout le PC")

    def _run_background(self, kind: str, status: str, work) -> None:
        """Exécute une tâche longue hors de l'interface, puis renvoie le résultat."""
        for button in (*self.mode_buttons, self.scan_button):
            button.configure(state="disabled")
        self.status.set(status)
        self.progress.start(12)

        self.console.log(status)

        def run() -> None:
            try:
                self.messages.put((kind, work()))
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                self.messages.put(("task_error", str(error)))

        threading.Thread(target=run, daemon=True).start()

    def _task_done(self) -> None:
        self.progress.stop()
        for button in (*self.mode_buttons, self.scan_button):
            button.configure(state="normal")
        self.status.set("Prêt à analyser")

    def _start_active_scan(self) -> None:
        self._run_background(
            "active_targets", "Inventaire des programmes…", active_targets
        )

    def _start_defender(self) -> None:
        full = messagebox.askyesnocancel(
            "Microsoft Defender",
            "Oui : analyse complète (longue)\nNon : analyse rapide\n\n"
            "Defender applique ses propres actions sur les menaces trouvées.",
            parent=self.root,
        )
        if full is None:
            return
        self._run_background(
            "defender_complete", "Analyse Defender en cours…",
            lambda: run_defender_scan(full),
        )

    def _update_signatures_online(self) -> None:
        key = simpledialog.askstring(
            "MalwareBazaar",
            "Auth-Key gratuite (auth.abuse.ch) — elle n'est pas enregistrée :",
            show="*", parent=self.root,
        )
        if not key:
            return
        current = self.signature_file
        self._run_background(
            "signatures_updated", "Téléchargement des signatures…",
            lambda: update_from_malwarebazaar(key.strip(), current),
        )

    def _toggle_pause(self) -> None:
        if self.pause_event is None or self.cancel_event is None:
            return
        if self.pause_event.is_set():
            self.pause_event.clear()
            self.pause_button.configure(text="[ Pause ]")
            self.status.set("Analyse reprise")
        else:
            self.pause_event.set()
            self.pause_button.configure(text="[ Reprendre ]")
            self.status.set("Analyse en pause")

    def _show_exclusions(self) -> None:
        window = tk.Toplevel(self.root)
        window.title("Exclusions d'analyse")
        window.geometry("720x380")
        window.configure(bg=BG)
        window.transient(self.root)

        tk.Label(
            window,
            text="Les chemins exclus ne seront pas parcourus lors des analyses.",
            bg=BG,
            fg=MUTED,
            font=(MONO, 9),
        ).pack(anchor="w", padx=14, pady=(14, 8))
        listbox = tk.Listbox(
            window,
            bg=PANEL,
            fg=TEXT,
            selectbackground=HOVER,
            relief="flat",
            font=(MONO, 9),
        )
        listbox.pack(fill="both", expand=True, padx=14, pady=(0, 10))

        def refresh() -> None:
            try:
                values = self.history_store.exclusions()
            except (OSError, sqlite3.Error) as error:
                messagebox.showerror(
                    "Exclusions indisponibles", str(error), parent=window
                )
                return
            listbox.delete(0, "end")
            for value in values:
                listbox.insert("end", value)

        def add() -> None:
            selected = filedialog.askdirectory(
                title="Choisir le dossier à exclure", parent=window
            )
            if not selected:
                return
            try:
                self.history_store.add_exclusion(selected)
            except (OSError, sqlite3.Error, ValueError) as error:
                messagebox.showerror(
                    "Ajout impossible", str(error), parent=window
                )
                return
            refresh()

        def remove() -> None:
            selection = listbox.curselection()
            if not selection:
                return
            try:
                self.history_store.remove_exclusion(listbox.get(selection[0]))
            except (OSError, sqlite3.Error) as error:
                messagebox.showerror(
                    "Suppression impossible", str(error), parent=window
                )
                return
            refresh()

        actions = tk.Frame(window, bg=BG)
        actions.pack(fill="x", padx=14, pady=(0, 14))
        tk.Button(
            actions,
            text="Ajouter un dossier",
            command=add,
            bg=PANEL_ALT,
            fg=TEXT,
            relief="flat",
            padx=10,
            pady=6,
        ).pack(side="left")
        tk.Button(
            actions,
            text="Retirer la sélection",
            command=remove,
            bg=PANEL_ALT,
            fg=TEXT,
            relief="flat",
            padx=10,
            pady=6,
        ).pack(side="left", padx=(8, 0))
        refresh()

    def _cancel_scan(self) -> None:
        if self.cancel_event is not None:
            self.cancel_event.set()
            self.status.set("Arrêt demandé…")

    def _drain_messages(self) -> None:
        # Reprogrammé d'abord : une boîte de dialogue ouverte ne bloque pas la protection.
        self.root.after(120, self._drain_messages)
        try:
            while True:
                kind, payload = self.messages.get_nowait()
                if kind == "progress":
                    update = payload
                    assert isinstance(update, ScanProgress)
                    self.stats.set(
                        f"{update.scanned:,} fichiers analysés · "
                        f"{update.findings:,} éléments à vérifier · "
                        f"{update.archive_members:,} membres d'archive · "
                        f"{update.cache_hits:,} en cache · "
                        f"{update.errors:,} erreurs"
                    )
                    if update.current_path in (
                        "Analyse terminée",
                        "Analyse interrompue",
                    ):
                        self.details.set(
                            f"{update.current_path}, préparation du rapport…"
                        )
                    elif update.scanned == 0:
                        self.details.set(f"Préparation : {update.current_path}")
                    else:
                        self.details.set(
                            f"Dernier fichier traité : {update.current_path}"
                        )
                        self.console.log(update.current_path)
                elif kind == "complete":
                    result = payload
                    assert isinstance(result, ScanResult)
                    self._finish_scan(result)
                elif kind == "error":
                    self._finish_with_error(str(payload))
                elif kind == "history_error":
                    self.details.set(
                        f"Analyse terminée, mais l'historique n'a pas pu être écrit : {payload}"
                    )
                elif kind == "audit_error":
                    self.details.set(f"Événement non journalisé : {payload}")
                elif kind == "task_error":
                    self._task_done()
                    self.console.log(str(payload), "error")
                    messagebox.showerror("Sentinelle", str(payload), parent=self.root)
                elif kind == "tool_result":
                    self._task_done()
                    title, lines = payload
                    self.console.log(f"{title} : terminé", "ok")
                    self._show_output(title, lines)
                elif kind == "recent_files":
                    self._task_done()
                    if payload:
                        self._start_scan(payload, "Fichiers récents")
                    else:
                        self.console.log("Aucun fichier modifié depuis 7 jours.", "ok")
                elif kind == "active_targets":
                    self._task_done()
                    self._start_scan(payload, "Programmes actifs et démarrage")
                elif kind == "defender_complete":
                    self._task_done()
                    code, output = payload
                    verdict = (
                        "Aucune menace restante signalée."
                        if code == 0
                        else f"Defender signale un problème ou une menace (code {code}). "
                        "Vérifie Sécurité Windows."
                    )
                    messagebox.showinfo(
                        "Microsoft Defender", f"{verdict}\n\n{output[-1500:]}",
                        parent=self.root,
                    )
                elif kind == "signatures_updated":
                    self._task_done()
                    path, added, total = payload
                    self.signature_file = str(path)
                    self._save_preferences()
                    messagebox.showinfo(
                        "Signatures", f"{added:,} nouvelles empreintes, {total:,} au total.",
                        parent=self.root,
                    )
                elif kind == "inventory_complete":
                    self._finish_inventory(payload)
                elif kind == "authenticode_complete":
                    self._finish_authenticode(payload)
                elif kind == "monitor_status":
                    if self.cancel_event is None:
                        self.details.set(str(payload))
                elif kind == "monitor_result":
                    self._finish_monitor_result(payload)
                elif kind == "monitor_changes":
                    self._finish_monitor_changes(payload)
                elif kind == "callback":
                    function, value = payload
                    function(value)
                elif kind == "guard":
                    self.tabs["protection"].handle(payload)
                elif kind == "report":
                    self.tabs["ia"].add(payload)
                elif kind == "notify":
                    if self.notifier is not None:
                        self.notifier(payload.level, payload.title, payload.message)
                elif kind == "neutralized":
                    self._finish_neutralize(payload)
                elif kind == "neutralize_summary":
                    self._show_neutralize_summary(payload)
        except queue.Empty:
            pass

    def _finish_scan(self, result: ScanResult) -> None:
        self.progress.stop()
        self.last_result = result
        self.last_findings = result.findings
        layers = tuple(
            sorted({finding.layer for finding in result.findings}, key=str.casefold)
        )
        self.layer_filter.configure(values=("Toutes", *layers))
        if self.filter_layer.get() not in ("Toutes", *layers):
            self.filter_layer.set("Toutes")
        self._apply_finding_filters()

        actionable_findings = sum(
            finding.severity != "Information" for finding in result.findings
        )
        status = (
            "Arrêtée"
            if result.cancelled
            else "Éléments à vérifier"
            if actionable_findings
            else "Analyse partielle"
            if result.errors
            else "Analyse terminée"
        )
        color = WARNING if actionable_findings or result.errors else ACCENT
        self.status.set(status)
        self.status_label.configure(
            fg=color,
            bg=PANEL_ALT if actionable_findings or result.errors else PANEL_ALT,
        )
        self.stats.set(
            f"{result.scanned:,} fichiers analysés · "
            f"{len(result.findings):,} éléments à vérifier · "
            f"{result.archive_members:,} membres d'archive · "
            f"{result.cache_hits:,} en cache · "
            f"{result.errors:,} erreurs · "
            f"{result.elapsed_seconds:.1f} s"
        )
        self.details.set(
            f"Chemins : {result.root} · SHA-256 calculé pour les fichiers lus."
            + (
                f" Cache indisponible : {result.cache_error}"
                if result.cache_error
                else ""
            )
        )
        self._set_metrics(
            status, f"{result.scanned:,}", f"{actionable_findings:,}"
        )
        self.export_button.configure(state="normal")
        self.console.log(
            f"{status} : {result.scanned} fichiers, {actionable_findings} à examiner, "
            f"{result.errors} erreurs, {result.elapsed_seconds:.1f} s",
            "warn" if actionable_findings or result.errors else "ok",
        )
        self._set_controls(scanning=False)

    def _apply_finding_filters(self, _event: tk.Event | None = None) -> None:
        if not hasattr(self, "table"):
            return
        filtered = filter_findings(
            self.last_findings,
            query=self.filter_query.get(),
            severity=self.filter_severity.get(),
            layer=self.filter_layer.get(),
        )
        index_by_identity = {
            id(finding): index for index, finding in enumerate(self.last_findings)
        }
        self.table.delete(*self.table.get_children())
        for finding in filtered:
            index = index_by_identity[id(finding)]
            self.table.insert(
                "",
                "end",
                iid=str(index),
                values=(
                    finding.category,
                    finding.layer,
                    f"{finding.score}/100",
                    finding.severity,
                    Path(finding.path).name,
                    finding.reason,
                ),
                tags=(finding.severity,),
            )

    def _finish_monitor_result(self, payload: object) -> None:
        if not isinstance(payload, ScanResult):
            return
        actionable = tuple(
            finding
            for finding in payload.findings
            if finding.severity != "Information"
        )
        self._record_audit(
            "surveillance",
            f"Changement analysé : {payload.scanned} fichiers, "
            f"{len(actionable)} signalements actionnables.",
            str(payload.root),
        )
        if self.cancel_event is not None:
            return
        if actionable:
            self.status.set("Éléments à vérifier détectés par la surveillance")
            self.details.set(
                f"{len(actionable)} signalements dans {payload.root}. "
                "Aucune suppression ou quarantaine automatique n'a été effectuée."
            )
            samples = "\n".join(
                f"• {Path(finding.path).name} — {finding.category}: {finding.reason}"
                for finding in actionable[:8]
            )
            remaining = len(actionable) - min(len(actionable), 8)
            if remaining:
                samples += f"\n… et {remaining} autre(s) élément(s)."
            messagebox.showwarning(
                "Surveillance périodique",
                f"{len(actionable)} élément(s) à vérifier dans :\n{payload.root}\n\n"
                f"{samples}\n\n"
                "Ouvre l'application et lance une analyse avant toute action.",
                parent=self.root,
            )
        elif payload.errors:
            self.details.set(
                f"Surveillance : {payload.errors} erreur(s) pendant l'analyse."
            )

    def _finish_monitor_changes(self, payload: object) -> None:
        if not isinstance(payload, tuple) or not all(
            isinstance(change, FileChange) for change in payload
        ):
            return
        counts = {
            kind: sum(change.kind == kind for change in payload)
            for kind in ("created", "modified", "deleted")
        }
        summary = (
            f"Changements observés : {counts['created']} création(s), "
            f"{counts['modified']} modification(s), "
            f"{counts['deleted']} suppression(s)."
        )
        assessment = self.behavior_guard.observe(payload)
        self._record_audit(
            "surveillance",
            f"{summary} Score RMC indicatif : {assessment.score}/100 "
            f"({assessment.label}).",
        )
        if assessment.should_alert:
            reasons = "\n".join(f"• {reason}" for reason in assessment.reasons)
            self.status.set("Activité de fichiers inhabituelle")
            self.details.set(
                f"RMC : score indicatif {assessment.score}/100. "
                "Aucune action automatique n'a été effectuée."
            )
            if self.cancel_event is None:
                messagebox.showwarning(
                    "Activité de fichiers à vérifier",
                    f"{assessment.label} détectée sur les "
                    f"{self.behavior_guard.window_seconds:g} dernières secondes.\n\n"
                    f"{reasons}\n\n"
                    "Ce signal n'est pas une preuve d'infection. "
                    "Sentinelle n'a bloqué ni modifié aucun fichier.",
                    parent=self.root,
                )
        elif self.cancel_event is None:
            self.details.set(summary)

    def _finish_with_error(self, message: str) -> None:
        self.console.log(message, "error")
        self.progress.stop()
        self.status.set("Erreur d'analyse")
        self.status_label.configure(fg=DANGER, bg=PANEL_ALT)
        self.details.set(message)
        self._set_controls(scanning=False)

    def _show_finding_details(self, _event: tk.Event) -> None:
        selection = self.table.selection()
        self.isolate_button.configure(state="disabled")
        if selection:
            index = int(selection[0])
            if index < len(self.last_findings):
                finding = self.last_findings[index]
                self.details.set(
                    f"{finding.path} · {finding.severity} · "
                    f"Couche : {finding.layer} · Score indicatif : "
                    f"{finding.score}/100 (pas une probabilité) · "
                    f"SHA-256 : {finding.sha256 or 'indisponible'} · "
                    f"{finding.reason}"
                )
                if (
                    finding.severity != "Information"
                    and not is_archive_member(finding.path)
                    and Path(finding.path).is_file()
                ):
                    self.isolate_button.configure(state="normal")

    def _quarantine_selected(self) -> None:
        selection = self.table.selection()
        if not selection:
            return
        index = int(selection[0])
        if index >= len(self.last_findings):
            return
        finding = self.last_findings[index]
        if is_archive_member(finding.path):
            messagebox.showwarning(
                "Archive",
                "Cette alerte concerne un membre d'archive. Analyse puis neutralise "
                "l'archive entière si nécessaire.",
                parent=self.root,
            )
            return
        self.neutralize({finding.path: finding.sha256})

    def _quarantine_dangerous(self) -> None:
        targets: dict[str, str] = {}
        for finding in self.last_findings:
            if (
                finding.severity in {"Élevée", "Critique"}
                and not is_archive_member(finding.path)
                and Path(finding.path).is_file()
                and not installed_location(finding.path)
                and protection_reason(finding.path) is None
            ):
                targets.setdefault(str(Path(finding.path).resolve()), finding.sha256)
        if not targets:
            messagebox.showinfo(
                "Aucune alerte à neutraliser",
                "Aucun fichier élevé ou critique ne peut être neutralisé.",
                parent=self.root,
            )
            return
        self.neutralize(targets)

    def neutralize(self, targets: dict[str, str], ask: bool = True) -> None:
        """Arrête, désactive au démarrage, isole puis retire chaque fichier."""
        if not ask:
            # Sans confirmation, jamais dans Windows ou Program Files.
            targets = {
                path: digest for path, digest in targets.items()
                if not installed_location(path) and protection_reason(path) is None
            }
        targets = {
            path: digest for path, digest in targets.items()
            if path not in self.neutralizing
        }
        if not targets:
            return
        if ask:
            names = "\n".join(f"• {path}" for path in list(targets)[:10])
            if len(targets) > 10:
                names += f"\n… et {len(targets) - 10} autre(s)."
            if any(installed_location(path) for path in targets):
                names += ("\n\nATTENTION : un fichier appartient à un programme installé "
                          "ou à Windows. Une fausse alerte peut le casser.")
            if not messagebox.askyesno(
                "Neutraliser",
                f"{names}\n\nSentinelle va arrêter les processus liés (travail non "
                "enregistré perdu), désactiver leur démarrage automatique, garder une "
                "copie chiffrée puis supprimer l'original. Continuer ?",
                parent=self.root,
            ):
                return
            # La protection en direct a pu agir pendant la question.
            targets = {p: h for p, h in targets.items() if p not in self.neutralizing}
            if not targets:
                return
        self.neutralizing.update(targets)
        self.isolate_button.configure(state="disabled")
        self.console.log(f"Neutralisation de {len(targets)} fichier(s)…", "warn")

        def run() -> None:
            lines: list[str] = []
            needs_admin = False
            for path, digest in targets.items():
                report = None
                error = ""
                try:
                    with self.neutralize_lock:
                        report = Neutralizer().neutralize(
                            path, digest or None, unattended=not ask)
                except Exception as caught:  # chaque fichier a son propre résultat
                    error = str(caught)
                lines.append(f"== {path}")
                if report is None:
                    lines += [f"[!!] {error}", "RÉSULTAT : ÉCHEC", ""]
                else:
                    lines += [*report.steps, f"RÉSULTAT : {report.verdict}", ""]
                    needs_admin = needs_admin or report.needs_admin
                self.messages.put(("neutralized", (path, report, error)))
            self.messages.put(("neutralize_summary", (lines, needs_admin, ask)))

        # Fil non « daemon » : Python attend sa fin avant de quitter.
        threading.Thread(target=run, name="sentinelle-neutralisation").start()

    def _finish_neutralize(self, payload: tuple) -> None:
        path, report, error = payload
        self.neutralizing.discard(path)
        verdict = f"ÉCHEC : {error}" if report is None else report.verdict
        done = report is not None and (report.removed or report.pending_reboot)
        self.console.log(f"{Path(path).name} : {verdict}", "ok" if done else "error")
        self._record_audit("neutralisation", verdict, path)
        protection = self.tabs["protection"]
        protection.log("info" if done else "erreur", f"{path} : {verdict}")
        if report is None or not report.removed:
            return
        protection.threats.pop(path, None)
        removed = os.path.normcase(os.path.abspath(report.path))
        self.last_findings = tuple(
            finding for finding in self.last_findings
            if not (
                (found := os.path.normcase(os.path.abspath(finding.path))) == removed
                or found.startswith(removed + "!")
            )
        )
        if self.last_result is not None:
            self.last_result = replace(self.last_result, findings=self.last_findings)
        self._apply_finding_filters()

    def _show_neutralize_summary(self, payload: tuple) -> None:
        lines, needs_admin, asked = payload
        if self.cancel_event is None:
            self.status.set("Neutralisation terminée")
        quarantine = self.tabs["quarantaine"]
        if getattr(quarantine, "visited", False):
            quarantine.on_show()
        if not asked:
            self.root.bell()
            return
        self._show_output("Rapport de neutralisation", lines)
        if needs_admin and os.name == "nt" and messagebox.askyesno(
            "Droits administrateur",
            "Certaines actions ont échoué faute de droits. Relancer Sentinelle en "
            "administrateur ? Il faudra ensuite relancer l'analyse.",
            parent=self.root,
        ):
            try:
                relaunch_as_admin()
            except OSError as error:
                self.console.log(str(error), "error")
                return
            self._close_app()

    def _export_report(self) -> None:
        if self.last_result is None:
            return
        filename = filedialog.asksaveasfilename(
            title="Exporter le rapport d'analyse",
            defaultextension=".json",
            initialfile="sentinelle-rapport.json",
            filetypes=(("Rapport JSON", "*.json"),),
        )
        if not filename:
            return
        report = {
            "product": "Sentinelle",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "scan": asdict(self.last_result),
        }
        try:
            with open(filename, "w", encoding="utf-8") as file:
                json.dump(report, file, ensure_ascii=False, indent=2)
        except OSError as error:
            messagebox.showerror("Export impossible", str(error), parent=self.root)
            return
        self.status.set("Rapport exporté")

    def _show_history(self) -> None:
        try:
            entries = self.history_store.recent()
        except (OSError, sqlite3.Error) as error:
            messagebox.showerror("Historique indisponible", str(error), parent=self.root)
            return

        window = tk.Toplevel(self.root)
        window.title("Historique des analyses")
        window.geometry("900x420")
        window.configure(bg=BG)
        history_table = ttk.Treeview(
            window,
            columns=("date", "root", "files", "findings", "duration"),
            show="headings",
        )
        if not entries:
            tk.Label(
                window,
                text="Aucune analyse enregistrée.",
                bg=BG,
                fg=MUTED,
                font=(MONO, 10),
            ).pack(pady=(18, 8))
        for column, heading, width in (
            ("date", "DATE UTC", 165),
            ("root", "DOSSIER", 390),
            ("files", "FICHIERS", 90),
            ("findings", "ALERTES", 80),
            ("duration", "DURÉE", 80),
        ):
            history_table.heading(column, text=heading)
            history_table.column(column, width=width, anchor="w")
        scrollbar = ttk.Scrollbar(
            window, orient="vertical", command=history_table.yview
        )
        history_table.configure(yscrollcommand=scrollbar.set)
        history_table.pack(side="left", fill="both", expand=True, padx=(12, 0), pady=12)
        scrollbar.pack(side="right", fill="y", padx=(0, 12), pady=12)
        for entry in entries:
            history_table.insert(
                "",
                "end",
                values=(
                    entry.scanned_at,
                    entry.root,
                    entry.files_scanned,
                    entry.findings,
                    f"{entry.elapsed_seconds:.1f} s",
                ),
            )
    def _set_controls(self, scanning: bool) -> None:
        state = "disabled" if scanning else "normal"
        self.banner.slow = scanning
        self.choose_button.configure(state=state)
        self.choose_files_button.configure(state=state)
        self.scan_button.configure(state=state)
        self.signature_button.configure(state=state)
        self.import_signatures_button.configure(state=state)
        self.rules_button.configure(state=state)
        self.tools_button.configure(state=state)
        self.archive_toggle.configure(state=state)
        self.amsi_toggle.configure(state=state)
        self.cache_toggle.configure(state=state)
        self.worker_selector.configure(state="readonly" if not scanning else "disabled")
        self.profile_selector.configure(state="readonly" if not scanning else "disabled")
        for button in self.mode_buttons:
            button.configure(state=state)
        self.exclusion_button.configure(state=state)
        self.export_button.configure(
            state="normal" if not scanning and self.last_result else "disabled"
        )
        self.cancel_button.configure(state="normal" if scanning else "disabled")
        self.pause_button.configure(state="normal" if scanning else "disabled")
        if not scanning:
            self.pause_button.configure(text="[ Pause ]")
            self.pause_event = None
            self.cancel_event = None

    def _set_metrics(self, state: str, scanned: str, findings: str) -> None:
        for label, value in zip(
            self.metric_labels, (state, scanned, findings)
        ):
            label.configure(text=value)


def _run_scheduled_scan(target: str) -> int:
    try:
        preferences = SettingsStore().load()
        history = ScanHistory()
        exclusions = history.exclusions()
        result = scan_paths(
            [Path(target)],
            scan_archives=preferences.scan_archives,
            scan_amsi=preferences.scan_amsi,
            use_cache=preferences.use_cache,
            workers=preferences.workers,
            signature_file=preferences.signature_file or str(SIGNATURE_FILE),
            rules_file=preferences.rules_file or str(RULES_FILE),
            exclusions=exclusions,
        )
        history.record(result)
        AuditLog().record(
            "analyse planifiée",
            f"Analyse terminée : {result.scanned} fichiers, "
            f"{len(result.findings)} éléments à vérifier, {result.errors} erreurs.",
            str(result.root),
        )
        return 1 if result.errors else 0
    except (OSError, sqlite3.Error, ValueError, subprocess.SubprocessError) as error:
        try:
            AuditLog().record(
                "analyse planifiée", f"Échec de l'analyse : {error}", target
            )
        except (OSError, sqlite3.Error, ValueError):
            return 3
        return 2


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Sentinelle — analyse locale")
    parser.add_argument(
        "--scan",
        metavar="CHEMIN",
        help="analyser un fichier ou dossier fourni par le menu contextuel",
    )
    parser.add_argument(
        "--scheduled-scan",
        metavar="DOSSIER",
        help=argparse.SUPPRESS,
    )
    arguments = parser.parse_args()
    if arguments.scheduled_scan:
        return _run_scheduled_scan(arguments.scheduled_scan)
    root = tk.Tk()
    SentinelleApp(root, initial_target=arguments.scan)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
