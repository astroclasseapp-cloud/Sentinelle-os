"""Le bureau : barre du haut, espaces de travail, lanceur, raccourcis, fond d'écran."""

from __future__ import annotations

import queue
import tkinter as tk
from datetime import datetime
from tkinter import messagebox
from typing import Callable

from . import NAME, VERSION, sysinfo
from .apps import register_all
from .compat import install_after_guard
from .config import OsConfig
from .context import AppContext
from .kernel import Kernel
from .tray import create_tray
from .theme import ACCENT, ALT, BG, DIM, HOVER, LOGO, MONO, MUTED, PANEL, TEXT
from .wm import WindowManager

WORKSPACES = 4
# Touches AZERTY des chiffres 1..4 (Alt+& é " ')
AZERTY_DIGITS = ("ampersand", "eacute", "quotedbl", "apostrophe")


class Desktop:
    def __init__(self, root: tk.Tk, kernel: Kernel, config: OsConfig, on_exit: Callable[[str], None]) -> None:
        install_after_guard()
        self.root = root
        self.kernel = kernel
        self.config = config
        self.on_exit = on_exit
        self.cpu = sysinfo.CpuMeter()
        self.cpu.sample()
        self._launcher: tk.Frame | None = None
        self._toast: tk.Label | None = None
        self._ending = False
        self._lock_overlay: tk.Frame | None = None
        self._bindings: list[str] = []
        self._hidden = False
        self._calls: queue.Queue = queue.Queue()
        register_all(kernel)

        self.frame = tk.Frame(root, bg=BG)
        self.frame.pack(fill="both", expand=True)
        self._build_panel()
        self.area = tk.Frame(self.frame, bg=BG)
        self.area.pack(fill="both", expand=True)
        self.wallpaper = tk.Canvas(self.area, bg=BG, highlightthickness=0)
        self.wallpaper.place(x=0, y=0, relwidth=1, relheight=1)
        self.wallpaper.bind("<Configure>", lambda _e: self._draw_wallpaper())
        self.wm = WindowManager(self.area, WORKSPACES, on_change=self._on_wm_change)
        if config.tiling:
            for workspace in range(1, WORKSPACES + 1):
                self.wm.tiling[workspace] = True
        self._bind_keys()
        self._tick_clock()
        self._tick_stats()
        self._drain_calls()
        self.refresh_panel()
        self.tray = create_tray(self.show_window, self.quit_from_tray, self._calls.put)
        if config.tray_enabled and self.tray.start():
            kernel.log("info", "icône de zone de notification active")
        kernel.log("info", "bureau démarré")

    # --- barre du haut -----------------------------------------------------------
    def _build_panel(self) -> None:
        self.panel = tk.Frame(self.frame, bg=PANEL, height=26)
        self.panel.pack(fill="x")
        self.panel.pack_propagate(False)
        launcher = tk.Label(self.panel, text=" ◢ SOS ", bg=ACCENT, fg=BG, font=(MONO, 10, "bold"), cursor="hand2")
        launcher.pack(side="left")
        launcher.bind("<Button-1>", lambda _e: self.show_launcher())
        self.workspace_buttons: list[tk.Label] = []
        for number in range(1, WORKSPACES + 1):
            button = tk.Label(self.panel, text=f" {number} ", bg=PANEL, fg=DIM, font=(MONO, 10, "bold"), cursor="hand2")
            button.pack(side="left")
            button.bind("<Button-1>", lambda _e, n=number: self.wm.switch(n))
            self.workspace_buttons.append(button)
        self.layout_label = tk.Label(self.panel, text="", bg=PANEL, fg=MUTED, font=(MONO, 9))
        self.layout_label.pack(side="left", padx=(8, 4))
        self.tasks = tk.Frame(self.panel, bg=PANEL)
        self.tasks.pack(side="left", fill="y")
        power = tk.Label(self.panel, text=" ⏻ ", bg=PANEL, fg=TEXT, font=(MONO, 11, "bold"), cursor="hand2")
        power.pack(side="right")
        power.bind("<Button-1>", self._power_menu)
        self.clock_var = tk.StringVar()
        tk.Label(self.panel, textvariable=self.clock_var, bg=PANEL, fg=TEXT, font=(MONO, 9, "bold")).pack(side="right", padx=6)
        self.stats_var = tk.StringVar()
        tk.Label(self.panel, textvariable=self.stats_var, bg=PANEL, fg=ACCENT, font=(MONO, 9)).pack(side="right", padx=6)
        tk.Frame(self.frame, bg=ACCENT, height=1).pack(fill="x")

    def refresh_panel(self) -> None:
        occupied = {item.workspace for item in self.wm.windows}
        for number, button in enumerate(self.workspace_buttons, 1):
            if number == self.wm.current:
                button.configure(bg=ACCENT, fg=BG)
            else:
                button.configure(bg=PANEL, fg=TEXT if number in occupied else DIM)
        tiled = self.wm.tiling.get(self.wm.current, False)
        self.layout_label.configure(text="[mosaïque]" if tiled else "[libre]")
        for child in self.tasks.winfo_children():
            child.destroy()
        for window in self.wm.in_workspace(self.wm.current):
            focused = window is self.wm.focused and not window.minimized
            label = tk.Label(
                self.tasks, text=f" {window.title[:22]}{' ·' if window.minimized else ''} ",
                bg=ALT if focused else PANEL, fg=TEXT if focused else MUTED,
                font=(MONO, 9), cursor="hand2",
            )
            label.pack(side="left", padx=1, pady=2)
            label.bind("<Button-1>", lambda _e, w=window: self.wm.focus(w, keyboard=True))

    def _on_wm_change(self) -> None:
        for process in self.kernel.running():
            if process.window is not None:
                process.workspace = process.window.workspace
        self.refresh_panel()

    def _tick_clock(self) -> None:
        self.clock_var.set(datetime.now().strftime("%a %d/%m %H:%M:%S"))
        self.frame.after(1000, self._tick_clock)

    def _tick_stats(self) -> None:
        cpu = self.cpu.sample()
        memory = sysinfo.memory()
        parts = []
        if cpu is not None:
            parts.append(f"CPU {cpu * 100:3.0f}%")
        if memory:
            parts.append(f"MEM {memory[0] / memory[1] * 100:3.0f}%")
        self.stats_var.set("  ".join(parts))
        self.frame.after(2000, self._tick_stats)

    # --- arrière-plan / zone de notification -------------------------------------------
    def _drain_calls(self) -> None:
        """Exécute dans le fil Tk les rappels venus du fil de l'icône (Tk n'est pas thread-safe)."""
        try:
            while True:
                self._calls.get_nowait()()
        except queue.Empty:
            pass
        except Exception as error:
            self.kernel.log("error", f"rappel de l'icône : {error}")
        self.frame.after(200, self._drain_calls)

    @property
    def in_background(self) -> bool:
        return self._hidden

    def can_hide(self) -> bool:
        return bool(self.config.close_to_tray and self.config.tray_enabled and self.tray.available and self.tray.ok)

    def hide_window(self, quiet: bool = False) -> None:
        """Masque l'OS ; la protection (Sentinelle, IA) continue de tourner."""
        self._hidden = True
        self.root.withdraw()
        self.tray.set_tooltip("Sentinelle OS — protection active en arrière-plan")
        if not quiet:
            self.tray.notify("Sentinelle OS", "La protection continue en arrière-plan. Clic sur l'icône pour rouvrir.")

    def show_window(self) -> None:
        was_hidden = self._hidden
        self._hidden = False
        self.root.deiconify()
        self.root.lift()
        try:
            self.root.focus_force()
        except tk.TclError:
            pass
        if was_hidden and self.config.has_password:
            self.lock()  # le mot de passe protège aussi le retour depuis l'icône

    def quit_from_tray(self) -> None:
        self.show_window()
        self.end_session("poweroff")

    def background_notify(self, level: str, title: str, message: str) -> None:
        """Notification de l'IA : toast si l'OS est visible, bulle Windows dans tous les cas."""
        self.kernel.log("warn" if level != "info" else "info", f"{title} {message}")
        if not self._hidden:
            self.notify(f"{title} : {message}"[:140], duration=6000)
        self.tray.notify(title, message, level)

    # --- fond d'écran ----------------------------------------------------------------
    def _draw_wallpaper(self) -> None:
        canvas = self.wallpaper
        canvas.delete("all")
        width, height = canvas.winfo_width(), canvas.winfo_height()
        if width < 50:
            return
        centre = width // 2
        top = max(40, height // 2 - 150)
        canvas.create_text(centre, top, text="\n".join(LOGO), fill=ACCENT, font=(MONO, 20, "bold"), justify="center", anchor="n")
        canvas.create_text(centre, top + 190, text=NAME.upper(), fill=TEXT, font=(MONO, 22, "bold"), anchor="n")
        canvas.create_text(
            centre, top + 235, fill=MUTED, font=(MONO, 10), anchor="n", justify="center",
            text=f"version {VERSION}\n\nAlt+Espace : lanceur   ·   Alt+Entrée : terminal   ·   Alt+1…4 : espaces",
        )
        for index, manifest in enumerate(self.kernel.manifests()):
            per_column = max(1, (height - 30) // 64)
            column, row = divmod(index, per_column)
            x, y = 46 + column * 90, 20 + row * 64
            tag = f"icon_{manifest.app_id}"
            canvas.create_text(x, y, text=manifest.icon, fill=ACCENT, font=(MONO, 18, "bold"), tags=(tag,), anchor="n")
            canvas.create_text(x, y + 30, text=manifest.name, fill=TEXT, font=(MONO, 8), tags=(tag,), anchor="n")
            canvas.tag_bind(tag, "<Double-Button-1>", lambda _e, a=manifest.app_id: self.launch(a))

    # --- applications ---------------------------------------------------------------------
    @property
    def locked(self) -> bool:
        return self._lock_overlay is not None

    def launch(self, app_id: str, **extra) -> None:
        if self.locked:
            return
        try:
            manifest = self.kernel.manifest(app_id)
        except KeyError:
            self.notify(f"application inconnue : {app_id}")
            return
        process, created = self.kernel.spawn(app_id, self.wm.current)
        if not created:
            window = process.window
            if window is not None:
                self.wm.focus(window, keyboard=True)
                handler = getattr(window.content, "handle_request", None)
                if callable(handler) and extra:
                    handler(extra)
            return
        try:
            window = self.wm.create(manifest.name, manifest.size, maximize=manifest.maximize)
        except tk.TclError as error:
            self.kernel.exit(process.pid)
            self.kernel.log("error", f"fenêtre impossible pour {manifest.name} : {error}")
            self.notify(f"{manifest.name} : fenêtre impossible ({error})")
            return
        process.window = window
        context = AppContext(self, self.kernel, self.config, window, process, dict(extra))
        window.on_closed = lambda pid=process.pid: self.kernel.exit(pid)
        process.terminate = window.close_now
        try:
            content = manifest.factory(window.body, context)
            content.pack(fill="both", expand=True)
        except Exception as error:  # une appli défaillante ne doit pas faire tomber le bureau
            self.kernel.log("error", f"{manifest.name} : {type(error).__name__}: {error}")
            window.close_now()
            self.notify(f"{manifest.name} n'a pas démarré : {error}")
            return
        window.content = content
        window.focus_body()
        self.refresh_panel()

    def request(self, action: str) -> None:
        if action == "lock":
            self.lock()
        elif action in ("logout", "reboot", "poweroff"):
            self.end_session(action)

    def notify(self, message: str, duration: int = 3500) -> None:
        if self._toast is not None:
            self._toast.destroy()
        toast = tk.Label(
            self.area, text=f"  {message}  ", bg=ALT, fg=TEXT, font=(MONO, 10), padx=8, pady=6,
            highlightthickness=1, highlightbackground=ACCENT,
        )
        toast.place(relx=1.0, rely=1.0, x=-12, y=-12, anchor="se")
        toast.lift()
        self._toast = toast
        self.root.after(duration, lambda: toast.destroy() if toast is self._toast else None)

    # --- lanceur ------------------------------------------------------------------------------
    def show_launcher(self) -> None:
        if self._launcher is not None:
            self.hide_launcher()
            return
        box = tk.Frame(self.root, bg=BG, highlightthickness=1, highlightbackground=ACCENT)
        box.place(relx=0.5, rely=0.2, anchor="n", width=520)
        query = tk.StringVar()
        top = tk.Frame(box, bg=ALT)
        top.pack(fill="x", padx=8, pady=(8, 4))
        tk.Label(top, text=" run ❯ ", bg=ACCENT, fg=BG, font=(MONO, 11, "bold")).pack(side="left")
        entry = tk.Entry(
            top, textvariable=query, bg=ALT, fg=TEXT, insertbackground=ACCENT, relief="flat",
            font=(MONO, 12), highlightthickness=0,
        )
        entry.pack(side="left", fill="x", expand=True, padx=6, ipady=3)
        results = tk.Listbox(
            box, bg=BG, fg=TEXT, selectbackground=HOVER, selectforeground=TEXT, relief="flat",
            highlightthickness=0, activestyle="none", font=(MONO, 11), height=7,
        )
        results.pack(fill="x", padx=8, pady=(0, 8))
        self._launcher = box
        matches: list = []

        def refill(*_args) -> None:
            matches[:] = self.kernel.find(query.get())
            results.delete(0, "end")
            for item in matches:
                results.insert("end", f" {item.icon:<3} {item.name:<14} {item.description}")
            if matches:
                results.selection_set(0)

        def move(step: int) -> str:
            current = results.curselection()
            index = (current[0] if current else -1) + step
            if matches:
                index = max(0, min(len(matches) - 1, index))
                results.selection_clear(0, "end")
                results.selection_set(index)
                results.see(index)
            return "break"

        def run(_event=None) -> str:
            current = results.curselection()
            self.hide_launcher()
            if current and matches:
                self.launch(matches[current[0]].app_id)
            return "break"

        query.trace_add("write", refill)
        entry.bind("<Return>", run)
        entry.bind("<Escape>", lambda _e: (self.hide_launcher(), "break")[1])
        entry.bind("<Up>", lambda _e: move(-1))
        entry.bind("<Down>", lambda _e: move(1))
        results.bind("<Double-Button-1>", run)
        refill()
        box.lift()
        entry.focus_set()

    def hide_launcher(self) -> None:
        if self._launcher is not None:
            self._launcher.destroy()
            self._launcher = None
            if self.wm.focused is not None:
                self.wm.focused.focus_body()

    # --- raccourcis ---------------------------------------------------------------------------------
    def _bind_keys(self) -> None:
        def bind(sequence: str, action: Callable[[], None]) -> None:
            def handler(_event: tk.Event) -> str:
                if not self.locked:
                    action()
                return "break"

            self.root.bind_all(sequence, handler)
            self._bindings.append(sequence)

        for number in range(1, WORKSPACES + 1):
            bind(f"<Alt-Key-{number}>", lambda n=number: self.wm.switch(n))
            bind(f"<Alt-Control-Key-{number}>", lambda n=number: self._send(n))
            bind(f"<Alt-{AZERTY_DIGITS[number - 1]}>", lambda n=number: self.wm.switch(n))
        bind("<Alt-Left>", lambda: self.wm.switch(max(1, self.wm.current - 1)))
        bind("<Alt-Right>", lambda: self.wm.switch(min(WORKSPACES, self.wm.current + 1)))
        bind("<Alt-Control-Left>", lambda: self._send(max(1, self.wm.current - 1)))
        bind("<Alt-Control-Right>", lambda: self._send(min(WORKSPACES, self.wm.current + 1)))
        bind("<Alt-space>", self.show_launcher)
        bind("<F1>", self.show_launcher)
        bind("<Alt-Return>", lambda: self.launch("terminal"))
        bind("<Alt-j>", lambda: self.wm.cycle(1))
        bind("<Alt-n>", lambda: self.wm.cycle(1))
        bind("<Alt-k>", lambda: self.wm.cycle(-1))
        bind("<Alt-q>", self._close_focused)
        bind("<Alt-f>", self._maximize_focused)
        bind("<Alt-t>", lambda: self.wm.toggle_tiling())
        bind("<Alt-l>", self.lock)
        bind("<F11>", self.toggle_fullscreen)

    def _send(self, workspace: int) -> None:
        if self.wm.focused is not None:
            self.wm.move_to(self.wm.focused, workspace)
            self.wm.switch(workspace)

    def _close_focused(self) -> None:
        if self.wm.focused is not None:
            self.wm.focused.request_close()

    def _maximize_focused(self) -> None:
        if self.wm.focused is not None:
            self.wm.focused.toggle_maximize()

    def toggle_fullscreen(self) -> None:
        try:
            self.root.attributes("-fullscreen", not self.root.attributes("-fullscreen"))
        except tk.TclError:
            pass

    # --- verrouillage / fin de session --------------------------------------------------------------
    def lock(self) -> None:
        if self.locked:
            return  # un second verrou remettrait à zéro la temporisation anti-essais
        if not self.config.has_password:
            self.notify("aucun mot de passe défini (Réglages) : rien à verrouiller")
            return
        from .login import LoginScreen

        self.hide_launcher()
        overlay = tk.Frame(self.root, bg=BG)
        overlay.place(x=0, y=0, relwidth=1, relheight=1)
        overlay.lift()
        self._lock_overlay = overlay

        def unlock() -> None:
            overlay.grab_release()
            overlay.destroy()
            self._lock_overlay = None
            if self.wm.focused is not None:
                self.wm.focused.focus_body()
            else:
                self.wm.refocus()

        screen = LoginScreen(overlay, self.config, unlock, locked=True)
        screen.pack(fill="both", expand=True)
        overlay.update_idletasks()
        try:
            overlay.grab_set()  # les clics ne traversent pas le verrou
        except tk.TclError:
            pass
        screen.entry.focus_force()

    def _power_menu(self, event: tk.Event) -> None:
        menu = tk.Menu(
            self.root, tearoff=0, bg=BG, fg=TEXT, activebackground=HOVER, activeforeground=TEXT,
            font=(MONO, 10), relief="flat", borderwidth=1,
        )
        menu.add_command(label="Verrouiller", command=self.lock)
        menu.add_command(label="Fermer la session", command=lambda: self.end_session("logout"))
        menu.add_command(label="Redémarrer", command=lambda: self.end_session("reboot"))
        menu.add_command(label="Éteindre", command=lambda: self.end_session("poweroff"))
        menu.tk_popup(event.x_root, event.y_root)

    def end_session(self, action: str) -> None:
        """Ferme les applis (chacune peut demander confirmation), puis rend la main."""
        if self._ending or self.locked:
            return
        labels = {"logout": "Fermer la session", "reboot": "Redémarrer", "poweroff": "Éteindre"}
        if self.wm.windows and not messagebox.askyesno(
            labels.get(action, "Quitter"),
            f"{len(self.wm.windows)} application(s) vont être fermées. Continuer ?",
            parent=self.root,
        ):
            return
        self._ending = True
        for window in list(self.wm.windows):
            window.request_close()  # les questions éventuelles (enregistrer ?) sont posées ici
        self._wait_close(action, 0)

    def _wait_close(self, action: str, attempts: int) -> None:
        if not self.wm.windows:
            self.on_exit(action)
            return
        if attempts >= 4:
            # Une appli a refusé (Annuler) : on abandonne pour de bon, on ne fermera pas plus tard.
            self._ending = False
            self.notify("fermeture annulée : une application est restée ouverte")
            return
        self.frame.after(500, self._wait_close, action, attempts + 1)

    def autostart(self) -> None:
        if self.config.autostart_sentinelle:
            self.launch("sentinelle")

    def destroy(self) -> None:
        self.tray.stop()
        self.wm.shutdown()
        for sequence in self._bindings:
            try:
                self.root.unbind_all(sequence)
            except tk.TclError:
                pass
        self.hide_launcher()
        self.frame.destroy()
