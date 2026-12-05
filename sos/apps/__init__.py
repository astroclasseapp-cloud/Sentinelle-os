"""Applications intégrées de Sentinelle OS."""

from __future__ import annotations

from ..kernel import AppManifest, Kernel


def _terminal(parent, ctx):
    from .terminal import TerminalApp
    return TerminalApp(parent, ctx)


def _files(parent, ctx):
    from .files import FilesApp
    return FilesApp(parent, ctx)


def _monitor(parent, ctx):
    from .monitor import MonitorApp
    return MonitorApp(parent, ctx)


def _editor(parent, ctx):
    from .editor import EditorApp
    return EditorApp(parent, ctx)


def _settings(parent, ctx):
    from .settings import SettingsApp
    return SettingsApp(parent, ctx)


def _about(parent, ctx):
    from .about import AboutApp
    return AboutApp(parent, ctx)


def _sentinelle(parent, ctx):
    from .sentinelle_app import SentinelleHost
    return SentinelleHost(parent, ctx)


def _security(name):
    def factory(parent, ctx):
        from . import security
        return getattr(security, name)(parent, ctx)
    return factory


def register_all(kernel: Kernel) -> None:
    for manifest in (
        AppManifest("sentinelle", "Sentinelle", "antivirus : analyse, protection, IA autonome", "◈",
                    single=True, size=(1240, 800), maximize=True,
                    keywords=("antivirus", "virus", "scan", "protection", "cerbère"), factory=_sentinelle),
        AppManifest("terminal", "Terminal", "ligne de commande sosh", ">_", size=(760, 460),
                    keywords=("shell", "console", "cmd", "bash"), factory=_terminal),
        AppManifest("files", "Fichiers", "explorateur de fichiers", "▤", size=(760, 500),
                    keywords=("explorateur", "dossier", "files"), factory=_files),
        AppManifest("monitor", "Moniteur", "CPU, mémoire, processus (type htop)", "≋", single=True,
                    size=(720, 540), keywords=("htop", "processus", "taskmgr", "cpu"), factory=_monitor),
        AppManifest("editor", "Éditeur", "éditeur de texte", "✎", size=(720, 500),
                    keywords=("texte", "notepad", "vim", "nano"), factory=_editor),
        AppManifest("settings", "Réglages", "options de Sentinelle OS", "⚙", single=True,
                    size=(640, 520), keywords=("options", "mot de passe", "config"), factory=_settings),
        AppManifest("about", "À propos", "infos système et raccourcis", "ⓘ", single=True,
                    size=(680, 560), keywords=("aide", "help", "raccourcis", "neofetch"), factory=_about),
    ):
        kernel.register(manifest)
    for app_id, title, desc, icon, cls, size, words in (
        ("netscan", "Scanner réseau", "ports ouverts sur ton réseau local", "◎", "NetScanApp", (700, 520), ("nmap", "ports", "réseau")),
        ("integrity", "Intégrité", "détecte les fichiers modifiés (SHA-256)", "#", "IntegrityApp", (680, 500), ("hash", "empreinte", "tripwire")),
        ("inspector", "Inspecteur", "analyse statique d'un fichier", "⌕", "InspectorApp", (720, 540), ("pe", "entropie", "strings", "malware")),
        ("eventlog", "Journaux", "alertes dans les journaux Windows", "☰", "LogsApp", (720, 520), ("evenements", "logs", "siem")),
        ("passwords", "Mots de passe", "audit hors ligne + générateur", "✱", "PasswordsApp", (680, 540), ("mdp", "password", "entropie")),
        ("ctf", "Labo CTF", "défis d'entraînement en cybersécurité", "⚑", "CtfApp", (700, 520), ("challenge", "crypto", "jeu")),
        ("codeaudit", "Audit de code", "cherche les failles dans ton code", "⌥", "CodeAuditApp", (760, 560), ("pentest", "faille", "sast")),
        ("connections", "Connexions", "qui parle à Internet + pare-feu", "⇄", "ConnectionsApp", (720, 520), ("netstat", "firewall", "pare-feu")),
        ("sysaudit", "Durcissement", "audit de la configuration de sécurité", "⛨", "HardeningApp", (700, 520), ("audit", "uac", "defender")),
        ("deception", "Leurres", "pièges, preuves et blocage automatique", "☠", "DecoysApp", (760, 600), ("honeypot", "defense", "intrus")),
    ):
        kernel.register(AppManifest(app_id, title, desc, icon, single=True, size=size, keywords=words,
                                    factory=_security(cls)))
