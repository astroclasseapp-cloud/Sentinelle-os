"""Paramètres de Sentinelle OS — pages comme Windows 11, chacune branchée sur de vrais réglages système :

Système · Bluetooth et appareils · Réseau et Internet · Personnalisation · Applications · Comptes ·
Heure et langue · Accessibilité · Confidentialité et sécurité · Mise à jour.

Les fonctions `parse_*`, `firewall_ruleset`, `valid_timezone`… sont pures (sans interface) pour pouvoir être testées.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .. import render, ui
from ..style import init_app, load_config, save_config

PAGES = [("Système", "pc"), ("Bluetooth et appareils", "bluetooth"), ("Réseau et Internet", "wifi"),
         ("Personnalisation", "personalize"), ("Applications", "apps"), ("Comptes", "user"),
         ("Heure et langue", "language"), ("Accessibilité", "access"), ("Confidentialité et sécurité", "privacy"),
         ("Mise à jour", "updates")]
SUBTITLES = ["Affichage, son, stockage", "Appareils", "État et connexions", "Couleurs, fond d'écran", "Applications installées", "Vos informations", "Date, langue, clavier", "Vision, audio", "Pare-feu, permissions", "Windows Update"]
SLUGS = {"systeme": 0, "bluetooth": 1, "reseau": 2, "personnalisation": 3, "applications": 4, "comptes": 5, "heure": 6,
         "accessibilite": 7, "securite": 8, "update": 9, "apropos": 0}
ACCENTS = ["#0078d4", "#8764b8", "#038387", "#e74856", "#ff8c00", "#107c10", "#e3008c", "#69797e"]
KEYBOARDS = {"fr": "Français (AZERTY)", "us": "Anglais US (QWERTY)", "be": "Belge", "ch": "Suisse", "de": "Allemand", "es": "Espagnol", "gb": "Anglais UK"}
WALLPAPERS = {"bloom": "Bloom", "aurore": "Aurore", "nuit": "Nuit", "uni": "Uni", "image": "Image perso"}


# ------------------------------------------------------------------------------------------ logique pure
def parse_xrandr_modes(text: str) -> tuple[str, list[str]]:
    """(sortie, modes) de la première sortie connectée d'après `xrandr`."""
    output, modes = "", []
    for line in text.splitlines():
        match = re.match(r"^(\S+) connected", line)
        if match and not output:
            output = match.group(1)
            continue
        if output and re.match(r"^\s+\d+x\d+", line):
            mode = line.split()[0]
            if mode not in modes:
                modes.append(mode)
        elif output and line and not line.startswith(" "):
            break
    return output, modes


def parse_ip_brief(text: str) -> list[tuple[str, str, str]]:
    """(interface, état, adresses) d'après `ip -brief address`."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            rows.append((parts[0], parts[1], ", ".join(parts[2:])))
    return rows


def parse_bluetooth_devices(text: str) -> list[tuple[str, str]]:
    """(adresse, nom) d'après `bluetoothctl devices`."""
    return [(m.group(1), m.group(2)) for m in (re.match(r"^Device\s+([0-9A-F:]{17})\s+(.+)$", l) for l in text.splitlines()) if m]


def valid_timezone(name: str, root: Path = Path("/usr/share/zoneinfo")) -> bool:
    """Un fuseau valide est un fichier de zoneinfo ; on refuse tout chemin qui sort du dossier."""
    if not name or name.startswith("/") or ".." in name.split("/"):
        return False
    return (root / name).is_file()


def list_timezones(root: Path = Path("/usr/share/zoneinfo")) -> list[str]:
    zones = []
    for area in ("Europe", "America", "Asia", "Africa", "Australia", "Pacific", "Atlantic", "Indian", "UTC"):
        base = root / area
        if base.is_file():
            zones.append(area)
        elif base.is_dir():
            zones += sorted(f"{area}/{p.name}" for p in base.iterdir() if p.is_file())
    return zones


def firewall_ruleset(allow_ping: bool = True) -> str:
    """Pare-feu nftables : tout le trafic entrant refusé sauf les connexions établies, la boucle locale et (option) ping."""
    ping = "        icmp type echo-request accept\n        icmpv6 type { echo-request, nd-neighbor-solicit, nd-router-advert } accept\n" if allow_ping else ""
    return ("table inet sentinelle_fw {\n    chain input {\n        type filter hook input priority 0; policy drop;\n"
            "        ct state established,related accept\n        iif lo accept\n" + ping +
            "        udp sport 67 udp dport 68 accept\n    }\n}\n")


def valid_hostname(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?", name or ""))


def valid_dns(value: str) -> list[str]:
    """Liste d'adresses IPv4/IPv6 valides tirée de « 1.1.1.1, 8.8.8.8 » (vide si l'une est invalide)."""
    import ipaddress
    out = []
    for part in re.split(r"[,\s]+", value.strip()):
        if not part:
            continue
        try:
            out.append(str(ipaddress.ip_address(part)))
        except ValueError:
            return []
    return out


def list_autostart() -> list[Path]:
    folder = Path.home() / ".config" / "autostart"
    return sorted(folder.glob("*.desktop")) if folder.is_dir() else []


# ------------------------------------------------------------------------------------------ interface
class Settings:
    def __init__(self, page: str = "") -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Paramètres")
        self.c = self.theme.colors
        self.config = load_config()
        self.root.geometry("1040x700")
        self.root.minsize(820, 560)
        self.index = 0
        self.nav: list[tk.Label] = []
        self.bars: list[tk.Frame] = []
        self._build_layout()
        self.show(SLUGS.get(page, 0))

    # -- structure
    def _build_layout(self) -> None:
        side = tk.Frame(self.root, bg=self.c["bg"], width=270)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        head = tk.Frame(side, bg=self.c["bg"])
        head.pack(fill="x", padx=16, pady=(20, 14))
        avatar = ui.photo(("avatar", self.theme.accent), lambda: render.circle_badge(44, self.theme.accent))
        tk.Label(head, image=avatar, text=self.config.get("username", "Robin")[:1].upper(), compound="center", fg="#ffffff",
                 font=self.theme.fonts["title"], bg=self.c["bg"]).pack(side="left")
        who = tk.Frame(head, bg=self.c["bg"])
        who.pack(side="left", padx=12)
        tk.Label(who, text=self.config.get("username", "Robin"), bg=self.c["bg"], fg=self.c["text"], font=self.theme.fonts["bold"]).pack(anchor="w")
        tk.Label(who, text="Compte local", bg=self.c["bg"], fg=self.c["sub"], font=self.theme.fonts["small"]).pack(anchor="w")
        self.search = tk.StringVar()
        entry = tk.Entry(side, textvariable=self.search, bg=self.c["input"], fg=self.c["text"], insertbackground=self.c["text"], relief="flat",
                         font=self.theme.fonts["body"])
        entry.pack(fill="x", padx=16, pady=(0, 12), ipady=7)
        self._placeholder(entry, "Rechercher un paramètre")
        self.search.trace_add("write", lambda *_: self._search())
        for i, (name, icon) in enumerate(PAGES):
            row = tk.Frame(side, bg=self.c["bg"], cursor="hand2")
            row.pack(fill="x", padx=8, pady=1)
            bar = tk.Frame(row, bg=self.c["bg"], width=4)
            bar.pack(side="left", fill="y", pady=10)
            self.bars.append(bar)
            img = ui.photo(("navicon", icon), lambda ic=icon: render.icon(ic, 22))
            tk.Label(row, image=img, bg=self.c["bg"]).pack(side="left", padx=(10, 8), pady=8)
            label = tk.Label(row, text=name, bg=self.c["bg"], fg=self.c["text"], anchor="w", font=self.theme.fonts["body"])
            label.pack(side="left", fill="x", expand=True)
            for w in (row, label):
                w.bind("<Button-1>", lambda _e, n=i: self.show(n))
            self.nav.append(row)  # type: ignore[arg-type]
        self.content = tk.Frame(self.root, bg=self.c["surface"])
        self.content.pack(side="left", fill="both", expand=True)
        self.title = tk.Label(self.content, text="", bg=self.c["surface"], fg=self.c["text"], font=self.theme.fonts["title"], anchor="w")
        self.title.pack(fill="x", padx=32, pady=(24, 8))
        self.scroll = ui.ScrollFrame(self.content, self.c["surface"])
        self.scroll.pack(fill="both", expand=True, padx=28, pady=(0, 16))
        self.body = self.scroll.inner

    def _placeholder(self, entry: tk.Entry, text: str) -> None:
        self._ph = text
        entry.insert(0, text)
        entry.configure(fg=self.c["sub"])

        def focus_in(_e) -> None:
            if entry.get() == text:
                entry.delete(0, "end")
                entry.configure(fg=self.c["text"])

        def focus_out(_e) -> None:
            if not entry.get():
                entry.insert(0, text)
                entry.configure(fg=self.c["sub"])
        entry.bind("<FocusIn>", focus_in)
        entry.bind("<FocusOut>", focus_out)

    def _search(self) -> None:
        needle = self.search.get().strip().lower()
        if not needle or needle == getattr(self, "_ph", "").lower():
            return
        for i, (name, _icon) in enumerate(PAGES):
            if needle in name.lower():
                self.show(i)
                return

    def show(self, index: int) -> None:
        self.index = index
        for i, row in enumerate(self.nav):
            color = self.c["surface2"] if i == index else self.c["bg"]
            row.configure(bg=color)
            for child in row.winfo_children():
                if child is not self.bars[i]:
                    child.configure(bg=color)
            self.bars[i].configure(bg=self.theme.accent if i == index else color)
        self.title.configure(text=PAGES[index][0] + "   ›   " + SUBTITLES[index])
        self.scroll.clear()
        getattr(self, f"page_{index}")()

    # -- aides
    def save(self, **values) -> None:
        self.config.update(values)
        save_config(self.config)

    def row(self, title: str, subtitle: str = "", icon: str | None = None) -> ui.Row:
        return ui.Row(self.body, title, subtitle, icon)

    def toggle_row(self, title: str, subtitle: str, key: str, icon: str | None = None, after=None) -> None:
        row = self.row(title, subtitle, icon)

        def changed(value: bool) -> None:
            self.save(**{key: value})
            if after:
                after(value)
        ui.Switch(row.control_area, bool(self.config.get(key)), changed).pack()

    def restart_session(self) -> None:
        try:
            Path("/run/sentinelle-action").write_text("session\n")
            subprocess.Popen(["pkill", "-TERM", "-f", "Xorg"])
        except OSError:
            messagebox.showinfo("Paramètres", "Redémarre la session pour appliquer ce réglage.")

    def combo(self, row: ui.Row, values: list[str], current: str, command) -> ttk.Combobox:
        box = ttk.Combobox(row.control_area, values=values, state="readonly", width=24)
        if current in values:
            box.set(current)
        box.bind("<<ComboboxSelected>>", lambda _e: command(box.get()))
        box.pack()
        return box

    # ---------------------------------------------------------------------------------- 0 Système
    def _hero(self) -> None:
        card = tk.Frame(self.body, bg=self.c["surface2"], highlightthickness=1, highlightbackground=self.c["border"])
        card.pack(fill="x", padx=2, pady=(0, 10))
        img = ui.photo(("hero", self.theme.accent), lambda: render.icon("pc", 72))
        tk.Label(card, image=img, bg=self.c["surface2"]).pack(side="left", padx=20, pady=18)
        box = tk.Frame(card, bg=self.c["surface2"])
        box.pack(side="left", pady=18)
        tk.Label(box, text=platform.node() or "sentinelle", bg=self.c["surface2"], fg=self.c["text"], font=self.theme.fonts["big"]).pack(anchor="w")
        tk.Label(box, text="Sentinelle OS · noyau Linux " + platform.release(), bg=self.c["surface2"], fg=self.c["sub"], font=self.theme.fonts["body"]).pack(anchor="w")
        for text, cmd in (("Renommer", self._rename_host),):
            ui.button(card, text, cmd).pack(side="right", padx=20)

    def page_0(self) -> None:
        self._hero()
        ui.heading(self.body, "Affichage")
        code, out = ui.run("xrandr", "--current")
        output, modes = parse_xrandr_modes(out) if code == 0 else ("", [])
        row = self.row("Résolution", f"Écran : {output or 'non détecté'} — actuellement {self.root.winfo_screenwidth()} × {self.root.winfo_screenheight()}", "pc")
        if modes:
            self.combo(row, modes, f"{self.root.winfo_screenwidth()}x{self.root.winfo_screenheight()}", lambda m: self._set_mode(output, m))
        ui.heading(self.body, "Son")
        row = self.row("Volume principal", "Règle le volume de sortie", "media")
        scale = tk.Scale(row.control_area, from_=0, to=100, orient="horizontal", length=220, showvalue=True, bg=self.c["surface2"], fg=self.c["text"],
                         troughcolor=self.c["surface"], highlightthickness=0, bd=0, command=lambda v: ui.run("amixer", "-q", "sset", "Master", f"{int(float(v))}%"))
        scale.set(self._current_volume())
        scale.pack()
        row = self.row("Muet", "Coupe le son de la sortie", "media")
        ui.Switch(row.control_area, False, lambda on: ui.run("amixer", "-q", "sset", "Master", "mute" if on else "unmute")).pack()
        ui.heading(self.body, "Notifications")
        self.toggle_row("Notifications des applications", "Affiche les bannières (les notifications restent dans le centre)", "notifications", "calendar")
        ui.heading(self.body, "Alimentation et veille")
        row = self.row("Éteindre l'écran après", "Économie d'énergie de l'affichage", "clock")
        self.combo(row, ["Jamais", "1 minute", "5 minutes", "10 minutes", "30 minutes"], self._dpms_label(), self._set_dpms)
        ui.heading(self.body, "Stockage")
        usage = shutil.disk_usage("/")
        row = self.row("Système (en mémoire vive)", f"{usage.free // 2**20} Mo libres sur {usage.total // 2**20} Mo — le système live s'exécute en RAM", "disk")
        bar = ttk.Progressbar(row.control_area, length=180, maximum=100, value=100 * (usage.total - usage.free) / max(1, usage.total))
        bar.pack()
        self._persistent_rows()
        ui.heading(self.body, "À propos")
        self._about_rows()

    def _persistent_rows(self) -> None:
        from .. import storage
        if storage.is_persistent():
            free = storage.free_space()
            row = self.row("Stockage persistant : activé", f"Tes fichiers, programmes et réglages sont conservés ({free // 2**30} Go libres sur le disque de données)", "disk")
            ui.button(row.control_area, "Réinitialiser…", self._reset_persistent).pack()
            return
        row = self.row("Stockage persistant : désactivé", "Sans disque de données, tout est perdu à l'extinction. Ajoute un disque vide d'au moins 4 Go à la machine virtuelle.", "disk")
        ui.button(row.control_area, "Configurer un disque…", self._setup_persistent).pack()

    def _setup_persistent(self) -> None:
        from .. import storage
        candidates = [d for d in storage.list_disks() if storage.check_formattable(d) is None]
        if not candidates:
            messagebox.showinfo("Stockage persistant", "Aucun disque vide d'au moins 4 Go n'est disponible.\nAjoute un second disque dur virtuel à la machine, puis réessaie.")
            return
        disk = candidates[0]
        if not messagebox.askyesno("Stockage persistant", f"Préparer le disque {disk.path} ({disk.human_size}) comme disque de données ?\n\nIl sera formaté : tout son contenu sera effacé."):
            return
        problem = storage.format_disk(disk)
        if problem:
            messagebox.showerror("Stockage persistant", problem)
            return
        messagebox.showinfo("Stockage persistant", "Disque prêt. Redémarre l'ordinateur : le système l'utilisera dès le prochain démarrage.")

    def _reset_persistent(self) -> None:
        from .. import storage
        if messagebox.askyesno("Réinitialiser", "Effacer tous les programmes installés et réglages au prochain démarrage ?\nLes mises à jour déjà installées restent."):
            if storage.request_reset():
                messagebox.showinfo("Réinitialiser", "Fait : la réinitialisation aura lieu au prochain démarrage.")
            else:
                messagebox.showerror("Réinitialiser", "Impossible d'écrire la demande.")

    def _about_rows(self) -> None:
        cpu = {}
        for line in ui.run("/usr/lib/sentinelle/cpuinfo")[1].splitlines():
            key, _, value = line.partition("=")
            cpu[key] = value
        mem = 0
        try:
            mem = int(Path("/proc/meminfo").read_text().splitlines()[0].split()[1]) // 1024
        except (OSError, ValueError, IndexError):
            pass
        row = self.row("Nom de l'appareil", platform.node(), "pc")
        ui.button(row.control_area, "Renommer", self._rename_host).pack()
        self.row("Processeur", f"{cpu.get('brand', '—')} · {os.cpu_count()} cœurs · {cpu.get('vendor', '')}")
        self.row("Mémoire installée", f"{mem} Mo")
        self.row("Système d'exploitation", "Sentinelle OS 1.3 — noyau Linux " + platform.release())
        self.row("Base du système", "Noyau compilé depuis github.com/torvalds/linux · programmes Ubuntu 24.04 · compatibilité .exe par Wine")

    def _current_volume(self) -> int:
        match = re.search(r"\[(\d+)%\]", ui.run("amixer", "sget", "Master")[1])
        return int(match.group(1)) if match else 60

    def _set_mode(self, output: str, mode: str) -> None:
        code, msg = ui.run("xrandr", "--output", output, "--mode", mode)
        if code:
            messagebox.showerror("Paramètres", msg or "Résolution refusée.")

    def _dpms_label(self) -> str:
        m = int(self.config.get("dpms_minutes", 10))
        return "Jamais" if m == 0 else (f"{m} minute" + ("s" if m > 1 else ""))

    def _set_dpms(self, label: str) -> None:
        minutes = 0 if label == "Jamais" else int(label.split()[0])
        self.save(dpms_minutes=minutes)
        if minutes:
            ui.run("xset", "s", str(minutes * 60), str(minutes * 60))
            ui.run("xset", "+dpms")
            ui.run("xset", "dpms", str(minutes * 60), str(minutes * 60), str(minutes * 60))
        else:
            ui.run("xset", "s", "off")
            ui.run("xset", "-dpms")

    def _rename_host(self) -> None:
        from tkinter import simpledialog
        name = simpledialog.askstring("Renommer", "Nouveau nom (lettres, chiffres, tirets) :", parent=self.root)
        if name is None:
            return
        if not valid_hostname(name):
            messagebox.showerror("Paramètres", "Nom invalide.")
            return
        try:
            Path("/etc/hostname").write_text(name + "\n")
        except OSError:
            pass
        ui.run("hostname", name)
        self.show(0)

    # ---------------------------------------------------------------------------------- 1 Bluetooth et appareils
    def page_1(self) -> None:
        ui.heading(self.body, "Bluetooth")
        code, out = ui.run("bluetoothctl", "show")
        if code == 127 or "No default controller" in out or not out:
            self.row("Bluetooth", "Aucun adaptateur Bluetooth détecté (dans une machine virtuelle, c'est normal).", "network")
        else:
            on = "Powered: yes" in out
            row = self.row("Bluetooth", "Active ou désactive l'adaptateur", "network")
            ui.Switch(row.control_area, on, lambda v: ui.run("bluetoothctl", "power", "on" if v else "off")).pack()
            for addr, name in parse_bluetooth_devices(ui.run("bluetoothctl", "devices")[1]):
                row = self.row(name, addr)
                ui.button(row.control_area, "Connecter", lambda a=addr: ui.run("bluetoothctl", "connect", a, timeout=20)).pack()
        ui.heading(self.body, "Souris")
        row = self.row("Vitesse du pointeur", "De -1 (lent) à +1 (rapide)", "pc")
        speed = tk.Scale(row.control_area, from_=-1.0, to=1.0, resolution=0.1, orient="horizontal", length=200, bg=self.c["surface2"], fg=self.c["text"],
                         troughcolor=self.c["surface"], highlightthickness=0, bd=0, command=self._set_speed)
        speed.set(float(self.config.get("mouse_speed", 0.0)))
        speed.pack()
        self.toggle_row("Défilement naturel", "Le contenu suit le mouvement des doigts", "natural_scroll", "pc", after=self._set_natural)
        ui.heading(self.body, "Clavier")
        row = self.row("Disposition du clavier", "S'applique tout de suite et au prochain démarrage de session", "settings")
        self.combo(row, list(KEYBOARDS.values()), KEYBOARDS.get(self.config.get("keyboard", "fr"), ""), self._set_keyboard)
        ui.heading(self.body, "Périphériques détectés")
        for line in ui.run("lsusb")[1].splitlines()[:8] or ["Aucun périphérique USB listé."]:
            self.row(line.split("ID", 1)[-1].strip() if "ID" in line else line)

    def _xinput_pointers(self) -> list[str]:
        out = ui.run("xinput", "list", "--short")[1]
        return [m.group(1) for m in re.finditer(r"id=(\d+)\s+\[slave\s+pointer", out)]

    def _set_speed(self, value: str) -> None:
        self.save(mouse_speed=float(value))
        for dev in self._xinput_pointers():
            ui.run("xinput", "set-prop", dev, "libinput Accel Speed", value)

    def _set_natural(self, on: bool) -> None:
        for dev in self._xinput_pointers():
            ui.run("xinput", "set-prop", dev, "libinput Natural Scrolling Enabled", "1" if on else "0")

    def _set_keyboard(self, label: str) -> None:
        code = next((k for k, v in KEYBOARDS.items() if v == label), "fr")
        self.save(keyboard=code)
        ui.run("setxkbmap", code)

    # ---------------------------------------------------------------------------------- 2 Réseau et Internet
    def page_2(self) -> None:
        ui.heading(self.body, "État")
        rows = parse_ip_brief(ui.run("ip", "-brief", "address")[1])
        for name, state, addrs in rows:
            if name == "lo":
                continue
            row = self.row(name, f"{'Connecté' if state == 'UP' else state} — {addrs or 'pas d’adresse'}", "network")
            if state == "UP":
                ui.button(row.control_area, "Renouveler (DHCP)", lambda n=name: self._dhcp(n)).pack()
        if not [r for r in rows if r[0] != "lo"]:
            self.row("Aucune connexion", "Aucune interface réseau détectée.", "network")
        ui.heading(self.body, "Test de connexion")
        row = self.row("Vérifier Internet", "Envoie un ping vers 1.1.1.1", "network")
        result = tk.Label(row.control_area, text="", bg=self.c["surface2"], fg=self.c["sub"])
        result.pack(side="left", padx=8)

        def test() -> None:
            code, _ = ui.run("ping", "-c", "1", "-W", "3", "1.1.1.1", timeout=6)
            result.configure(text="Connecté" if code == 0 else "Pas de réponse", fg=self.c["ok"] if code == 0 else self.c["danger"])
        ui.button(row.control_area, "Tester", test).pack(side="left")
        ui.heading(self.body, "DNS")
        current = ", ".join(re.findall(r"^nameserver\s+(\S+)", Path("/etc/resolv.conf").read_text() if Path("/etc/resolv.conf").exists() else "", re.M))
        row = self.row("Serveurs DNS", "Séparés par des virgules (ex. 1.1.1.1, 9.9.9.9)", "settings")
        var = tk.StringVar(value=current)
        tk.Entry(row.control_area, textvariable=var, width=26, bg=self.c["input"], fg=self.c["text"], insertbackground=self.c["text"], relief="flat").pack(side="left", padx=6, ipady=4)
        ui.button(row.control_area, "Appliquer", lambda: self._set_dns(var.get())).pack(side="left")
        ui.heading(self.body, "Wi-Fi")
        iw = ui.run("iw", "dev")[1]
        self.row("Wi-Fi", "Adaptateur détecté : " + iw.splitlines()[1].strip() if iw and len(iw.splitlines()) > 1
                 else "Aucun adaptateur Wi-Fi (les machines virtuelles utilisent une connexion filaire).", "network")

    def _dhcp(self, name: str) -> None:
        ui.run("sh", "-c", f"busybox udhcpc -i {re.sub(r'[^A-Za-z0-9_.-]', '', name)} -q -n -t 5 -s /usr/share/udhcpc/default.script", timeout=15)
        self.show(2)

    def _set_dns(self, text: str) -> None:
        servers = valid_dns(text)
        if not servers:
            messagebox.showerror("Paramètres", "Adresse DNS invalide.")
            return
        try:
            Path("/etc/resolv.conf").write_text("".join(f"nameserver {s}\n" for s in servers))
        except OSError as exc:
            messagebox.showerror("Paramètres", str(exc))
            return
        self.show(2)

    # ---------------------------------------------------------------------------------- 3 Personnalisation
    def page_3(self) -> None:
        ui.heading(self.body, "Thème du bureau")
        row = self.row("Interface", "Windows 11 par défaut ; le thème hacker (noir, blanc, bleu) est le bureau Sentinelle d'origine", "shield")
        self.combo(row, ["Windows 11", "Hacker (Sentinelle)"], "Hacker (Sentinelle)" if self.config.get("shell") == "hacker" else "Windows 11",
                   lambda v: (self.save(shell="hacker" if v.startswith("Hacker") else "windows"), self.restart_session()))
        row = self.row("Sécurité Sentinelle", "Apparence de l'application antivirus (prend effet à sa prochaine ouverture)", "shield")
        names = {"Windows 11 (sombre)": "win11", "Windows 11 clair": "win11clair", "Aurore (violet)": "aurore",
                 "Océan (turquoise)": "ocean", "Hacker (terminal)": "hacker"}
        current = next((k for k, v in names.items() if v == self.config.get("app_theme", "win11")), "Windows 11 (sombre)")
        self.combo(row, list(names), current, lambda v: self.save(app_theme=names.get(v, "win11")))
        row = self.row("Mode des couleurs", "Clair ou sombre", "photos")
        self.combo(row, ["Sombre", "Clair"], "Clair" if self.config.get("mode") == "light" else "Sombre",
                   lambda v: (self.save(mode="light" if v == "Clair" else "dark"), self.restart_session()))
        ui.heading(self.body, "Couleur d'accentuation")
        row = self.row("Couleur", "Boutons, sélection, indicateurs")
        for color in ACCENTS:
            swatch = tk.Label(row.control_area, bg=color, width=3, height=1, cursor="hand2", highlightthickness=2 if color == self.config.get("accent") else 0,
                              highlightbackground=self.c["text"])
            swatch.pack(side="left", padx=3)
            swatch.bind("<Button-1>", lambda _e, c=color: (self.save(accent=c), self.restart_session()))
        ui.heading(self.body, "Arrière-plan")
        grid = tk.Frame(self.body, bg=self.c["surface"])
        grid.pack(fill="x", pady=4)
        self._thumbs = []
        for i, (key, label) in enumerate(WALLPAPERS.items()):
            if key == "image":
                thumb = render.solid_panel((128, 78), "#3a3a3a", 8)
            else:
                thumb = render.wallpaper(128, 78, key, self.theme.accent).convert("RGBA")
                thumb.putalpha(render.rounded_mask((128, 78), 8))
            photo = ui.photo(("wp", key, self.theme.accent), lambda t=thumb: t)
            cell = tk.Frame(grid, bg=self.c["surface"], highlightthickness=2 if self.config.get("wallpaper") == key else 0, highlightbackground=self.theme.accent)
            cell.grid(row=0, column=i, padx=6, pady=4)
            lab = tk.Label(cell, image=photo, bg=self.c["surface"], cursor="hand2")
            lab.pack()
            tk.Label(cell, text=label, bg=self.c["surface"], fg=self.c["text"], font=self.theme.fonts["small"]).pack()
            lab.bind("<Button-1>", lambda _e, k=key: self._pick_wallpaper(k))
        ui.heading(self.body, "Barre des tâches")
        self.toggle_row("Alignement au centre", "Désactive pour aligner les icônes à gauche", "taskbar_center", "settings", after=lambda _v: self.restart_session())
        from ..catalog import APPS
        pinned = set(self.config.get("pinned", []))
        for key in ("explorer", "browser", "code", "notepad", "terminal", "sentinelle", "settings", "calc", "paint", "photos", "taskmgr", "media"):
            if key in APPS:
                row = self.row(APPS[key].title, "Épingler à la barre des tâches", APPS[key].icon)
                ui.Switch(row.control_area, key in pinned, lambda on, k=key: self._pin(k, on)).pack()

    def _pick_wallpaper(self, key: str) -> None:
        if key == "image":
            name = filedialog.askopenfilename(filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp *.webp"), ("Tous", "*")])
            if not name:
                return
            self.save(wallpaper="image", wallpaper_file=name)
        else:
            self.save(wallpaper=key)
        self.restart_session()

    def _pin(self, key: str, on: bool) -> None:
        pinned = [k for k in self.config.get("pinned", []) if k != key]
        if on:
            pinned.append(key)
        self.save(pinned=pinned)
        self.restart_session()

    # ---------------------------------------------------------------------------------- 4 Applications
    def page_4(self) -> None:
        from ..catalog import APPS, installed_windows_programs
        ui.heading(self.body, "Programmes Windows (.exe)")
        row = self.row("Installer un programme", "Ouvre l'assistant : choisis un .exe ou .msi, il s'exécute avec Wine", "installer")
        ui.button(row.control_area, "Installer…", lambda: subprocess.Popen([os.sys.executable, "-m", "winos.apps", "installer"]), accent=True).pack()
        progs = installed_windows_programs()
        if not progs:
            self.row("Aucun programme Windows installé", "Les programmes installés apparaîtront ici et dans le menu Démarrer.")
        for app in progs:
            row = self.row(app.title, app.key[5:], "installer")
            ui.button(row.control_area, "Ouvrir", lambda k=app.key: subprocess.Popen([os.sys.executable, "-m", "winos.apps", "store"])).pack()
        ui.heading(self.body, "Applications du système")
        for app in APPS.values():
            self.row(app.title, app.category, app.icon)
        ui.heading(self.body, "Applications au démarrage")
        entries = list_autostart()
        if not entries:
            self.row("Aucune application au démarrage", "Place un fichier .desktop dans ~/.config/autostart pour en ajouter.")
        for path in entries:
            row = self.row(path.stem, str(path))
            ui.Switch(row.control_area, "Hidden=true" not in path.read_text(errors="replace"), lambda on, p=path: self._autostart(p, on)).pack()
        ui.heading(self.body, "Applications par défaut")
        row = self.row("Navigateur web", "Utilisé pour ouvrir les liens", "browser")
        ui.button(row.control_area, "Définir Epiphany", lambda: ui.run("xdg-settings", "set", "default-web-browser", "epiphany-browser.desktop")).pack()

    def _autostart(self, path: Path, on: bool) -> None:
        text = path.read_text(errors="replace")
        text = re.sub(r"^Hidden=.*\n?", "", text, flags=re.M)
        path.write_text(text if on else text.rstrip("\n") + "\nHidden=true\n")

    # ---------------------------------------------------------------------------------- 5 Comptes
    def page_5(self) -> None:
        ui.heading(self.body, "Ton compte")
        row = self.row("Nom affiché", "Apparaît dans le menu Démarrer et les Paramètres", "pc")
        var = tk.StringVar(value=self.config.get("username", "Robin"))
        tk.Entry(row.control_area, textvariable=var, width=22, bg=self.c["input"], fg=self.c["text"], insertbackground=self.c["text"], relief="flat").pack(side="left", padx=6, ipady=4)
        ui.button(row.control_area, "Enregistrer", lambda: (self.save(username=var.get().strip()[:40] or "Robin"), self.show(5))).pack(side="left")
        ui.heading(self.body, "Mot de passe de la session")
        row = self.row("Changer le mot de passe (root)", "Utilisé pour le terminal et les opérations d'administration", "shield")
        ui.button(row.control_area, "Modifier…", self._change_password).pack()
        self.row("Connexion automatique", "Cette image démarre directement sur le bureau (système live, sans écran de connexion).", "settings")
        self.row("Type de compte", "Administrateur (root) — dans un système live, tout tourne avec les droits complets.", "pc")

    def _change_password(self) -> None:
        from tkinter import simpledialog
        first = simpledialog.askstring("Mot de passe", "Nouveau mot de passe :", show="•", parent=self.root)
        if not first:
            return
        if len(first) < 6:
            messagebox.showerror("Paramètres", "Au moins 6 caractères.")
            return
        again = simpledialog.askstring("Mot de passe", "Confirme le mot de passe :", show="•", parent=self.root)
        if first != again:
            messagebox.showerror("Paramètres", "Les mots de passe ne correspondent pas.")
            return
        proc = subprocess.run(["chpasswd"], input=f"root:{first}\n", text=True, capture_output=True)
        messagebox.showinfo("Paramètres", "Mot de passe modifié pour cette session." if proc.returncode == 0 else "Échec : " + proc.stderr.strip())

    # ---------------------------------------------------------------------------------- 6 Heure et langue
    def page_6(self) -> None:
        import time
        ui.heading(self.body, "Date et heure")
        self.row("Heure actuelle", time.strftime("%A %d %B %Y — %H:%M:%S"), "clock")
        row = self.row("Fuseau horaire", "Change l'heure affichée tout de suite", "clock")
        zones = list_timezones()
        self.combo(row, zones, self.config.get("timezone", "Europe/Paris"), self._set_timezone)
        ui.heading(self.body, "Langue et région")
        self.row("Langue d'affichage", "Français (France)", "photos")
        row = self.row("Clavier", "Disposition du clavier", "settings")
        self.combo(row, list(KEYBOARDS.values()), KEYBOARDS.get(self.config.get("keyboard", "fr"), ""), self._set_keyboard)

    def _set_timezone(self, name: str) -> None:
        if not valid_timezone(name):
            messagebox.showerror("Paramètres", "Fuseau inconnu.")
            return
        self.save(timezone=name)
        try:
            link = Path("/etc/localtime")
            if link.exists() or link.is_symlink():
                link.unlink()
            link.symlink_to(f"/usr/share/zoneinfo/{name}")
            Path("/etc/timezone").write_text(name + "\n")
        except OSError as exc:
            messagebox.showerror("Paramètres", str(exc))
        self.show(6)

    # ---------------------------------------------------------------------------------- 7 Accessibilité
    def page_7(self) -> None:
        ui.heading(self.body, "Affichage")
        row = self.row("Taille du texte", "Agrandit le texte dans tout le système (redémarre la session)", "photos")
        scale = tk.Scale(row.control_area, from_=0.8, to=1.6, resolution=0.1, orient="horizontal", length=200, bg=self.c["surface2"], fg=self.c["text"],
                         troughcolor=self.c["surface"], highlightthickness=0, bd=0)
        scale.set(float(self.config.get("text_scale", 1.0)))
        scale.pack(side="left")
        ui.button(row.control_area, "Appliquer", lambda: (self.save(text_scale=float(scale.get())), self.restart_session())).pack(side="left", padx=6)
        self.toggle_row("Thèmes à contraste élevé", "Fond noir, texte blanc et jaune, bordures nettes", "high_contrast", "photos", after=lambda _v: self.restart_session())
        ui.heading(self.body, "Interaction")
        row = self.row("Clavier visuel", "Ouvre un clavier à l'écran (si onboard est installé)", "settings")
        ui.button(row.control_area, "Ouvrir", lambda: subprocess.Popen(["onboard"]) if shutil.which("onboard") else messagebox.showinfo("Paramètres", "Clavier visuel non installé dans cette image.")).pack()
        row = self.row("Loupe", "Agrandit une zone de l'écran (Win + +) — nécessite xzoom", "photos")
        ui.button(row.control_area, "Lancer", lambda: subprocess.Popen(["xzoom"]) if shutil.which("xzoom") else messagebox.showinfo("Paramètres", "Loupe non installée dans cette image.")).pack()

    # ---------------------------------------------------------------------------------- 8 Confidentialité et sécurité
    def page_8(self) -> None:
        ui.heading(self.body, "Sécurité Sentinelle")
        row = self.row("Sécurité Sentinelle", "Antivirus, outils réseau, leurres, journal des preuves", "shield")
        ui.button(row.control_area, "Ouvrir", lambda: subprocess.Popen([os.sys.executable, "-m", "winos.apps", "sentinelle"]), accent=True).pack()
        ui.heading(self.body, "Pare-feu")
        active = "sentinelle_fw" in ui.run("nft", "list", "tables")[1]
        row = self.row("Pare-feu du système", "Bloque toutes les connexions entrantes non sollicitées (nftables)", "shield")
        ui.Switch(row.control_area, active, self._firewall).pack()
        ui.heading(self.body, "Journaux et rapports")
        crashes = sorted(Path("/var/crash").glob("*.txt")) if Path("/var/crash").is_dir() else []
        self.row("Rapports de plantage", f"{len(crashes)} rapport(s) dans /var/crash", "taskmgr")
        for path in crashes[-5:]:
            row = self.row(path.name, "")
            ui.button(row.control_area, "Lire", lambda p=path: subprocess.Popen([os.sys.executable, "-m", "winos.apps", "notepad", str(p)])).pack()
        log = Path.home() / ".local" / "state" / "sentinelle" / "errors.log"
        row = self.row("Journal des erreurs des applications", str(log), "notepad")
        ui.button(row.control_area, "Ouvrir", lambda: subprocess.Popen([os.sys.executable, "-m", "winos.apps", "notepad", str(log)])).pack()
        ui.heading(self.body, "Vie privée")
        self.row("Télémétrie", "Aucune : ce système n'envoie aucune donnée nulle part.", "shield")
        self.row("Localisation", "Désactivée : aucun service de localisation n'est installé.", "network")

    def _firewall(self, on: bool) -> None:
        if on:
            proc = subprocess.run(["nft", "-f", "-"], input=firewall_ruleset(), text=True, capture_output=True)
        else:
            proc = subprocess.run(["nft", "delete", "table", "inet", "sentinelle_fw"], text=True, capture_output=True)
        if proc.returncode:
            messagebox.showerror("Paramètres", proc.stderr.strip() or "nftables indisponible.")
            self.show(8)

    # ---------------------------------------------------------------------------------- 9 Mise à jour
    def page_9(self) -> None:
        from .updates import current_version
        ui.heading(self.body, "Mise à jour de Sentinelle OS")
        row = self.row("Version installée", current_version(), "updates")
        ui.button(row.control_area, "Rechercher des mises à jour", lambda: subprocess.Popen([os.sys.executable, "-m", "winos.apps", "updates"]), accent=True).pack()
        self.row("Source", "Les versions sont publiées sur GitHub Releases ; l'image téléchargée est vérifiée par SHA-256 avant toute utilisation.", "shield")
        self.row("Installation", "Jamais automatique : tu choisis quand démarrer sur la nouvelle image. Tes données du disque persistant ne sont pas touchées.", "settings")


def run(arg: str = "") -> None:
    Settings(arg).root.mainloop()
