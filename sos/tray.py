"""Icône dans la zone de notification Windows (ctypes, sans dépendance) + bulles.

Sur Windows : fil dédié avec sa propre boucle de messages. Ailleurs : NullTray
(les notifications sont simplement journalisées), ce qui permet de tester.
"""

from __future__ import annotations

import sys
import threading
from typing import Callable

IS_WINDOWS = sys.platform == "win32"


class NullTray:
    """Remplaçant sans effet (Linux, ou icône désactivée)."""

    available = False

    def __init__(self, *_args, **_kwargs) -> None:
        self.sent: list[tuple[str, str, str]] = []

    def start(self) -> bool:
        return False

    def stop(self) -> None:
        return None

    def notify(self, title: str, message: str, level: str = "info") -> None:
        self.sent.append((level, title, message))

    def set_tooltip(self, text: str) -> None:
        return None


def create_tray(on_open: Callable[[], None], on_quit: Callable[[], None],
                dispatch: Callable[[Callable[[], None]], None]) -> "NullTray | WindowsTray":
    if IS_WINDOWS:
        return WindowsTray(on_open, on_quit, dispatch)
    return NullTray()


if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes

    WM_USER = 0x0400
    WM_TRAY = WM_USER + 20
    WM_COMMAND = 0x0111
    WM_DESTROY = 0x0002
    WM_CLOSE = 0x0010
    WM_NULL = 0x0000
    WM_LBUTTONUP = 0x0202
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205
    NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
    NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 1, 2, 4, 0x10
    NIIF = {"info": 1, "warning": 2, "error": 3}
    MF_STRING = 0
    TPM_RIGHTBUTTON = 2
    TPM_RETURNCMD = 0x0100
    HWND_MESSAGE = -3
    IDI_APPLICATION = 32512
    ID_OPEN, ID_QUIT = 1, 2

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HANDLE), ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HANDLE), ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HANDLE), ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256), ("uTimeout", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64), ("dwInfoFlags", wintypes.DWORD),
        ]

    class WindowsTray:
        available = True

        def __init__(self, on_open, on_quit, dispatch) -> None:
            self.on_open, self.on_quit, self.dispatch = on_open, on_quit, dispatch
            self.hwnd = None
            self.thread: threading.Thread | None = None
            self.ready = threading.Event()
            self.ok = False
            self._proc = WNDPROC(self._wnd_proc)
            self._tip = "Sentinelle OS"
            self._lock = threading.Lock()

        # --- cycle de vie ---
        def start(self) -> bool:
            self.thread = threading.Thread(target=self._run, daemon=True, name="tray")
            self.thread.start()
            self.ready.wait(3)
            return self.ok

        def stop(self) -> None:
            if self.hwnd:
                ctypes.windll.user32.PostMessageW(self.hwnd, WM_CLOSE, 0, 0)

        def _data(self, flags: int) -> NOTIFYICONDATAW:
            data = NOTIFYICONDATAW()
            data.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
            data.hWnd = self.hwnd
            data.uID = 1
            data.uFlags = flags
            data.uCallbackMessage = WM_TRAY
            data.hIcon = ctypes.windll.user32.LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION))
            data.szTip = self._tip[:127]
            return data

        def _run(self) -> None:
            user32 = ctypes.windll.user32
            user32.DefWindowProcW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
            user32.DefWindowProcW.restype = LRESULT
            kernel32 = ctypes.windll.kernel32
            kernel32.GetModuleHandleW.restype = wintypes.HINSTANCE
            instance = kernel32.GetModuleHandleW(None)
            window_class = WNDCLASSW()
            window_class.lpfnWndProc = self._proc
            window_class.hInstance = instance
            window_class.lpszClassName = "SentinelleOSTray"
            user32.RegisterClassW(ctypes.byref(window_class))
            user32.CreateWindowExW.restype = wintypes.HWND
            self.hwnd = user32.CreateWindowExW(
                0, "SentinelleOSTray", "Sentinelle OS", 0, 0, 0, 0, 0,
                wintypes.HWND(HWND_MESSAGE), None, instance, None,
            )
            if not self.hwnd:
                self.ready.set()
                return
            shell = ctypes.windll.shell32
            self.ok = bool(shell.Shell_NotifyIconW(NIM_ADD, ctypes.byref(self._data(NIF_MESSAGE | NIF_ICON | NIF_TIP))))
            self.ready.set()
            message = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(message))
                user32.DispatchMessageW(ctypes.byref(message))

        # --- messages Windows ---
        def _wnd_proc(self, hwnd, message, wparam, lparam):
            user32 = ctypes.windll.user32
            if message == WM_TRAY:
                if lparam in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    self._call(self.on_open)
                elif lparam == WM_RBUTTONUP:
                    self._menu(hwnd)
                return 0
            if message == WM_CLOSE:
                ctypes.windll.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._data(0)))
                user32.DestroyWindow(hwnd)
                return 0
            if message == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, message, wparam, lparam)

        def _menu(self, hwnd) -> None:
            user32 = ctypes.windll.user32
            menu = user32.CreatePopupMenu()
            user32.AppendMenuW(menu, MF_STRING, ID_OPEN, "Ouvrir Sentinelle OS")
            user32.AppendMenuW(menu, MF_STRING, ID_QUIT, "Quitter")
            point = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(point))
            user32.SetForegroundWindow(hwnd)
            choice = user32.TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD, point.x, point.y, 0, hwnd, None)
            user32.PostMessageW(hwnd, WM_NULL, 0, 0)
            user32.DestroyMenu(menu)
            if choice == ID_OPEN:
                self._call(self.on_open)
            elif choice == ID_QUIT:
                self._call(self.on_quit)

        def _call(self, function: Callable[[], None]) -> None:
            try:
                self.dispatch(function)
            except Exception:
                pass

        # --- API ---
        def notify(self, title: str, message: str, level: str = "info") -> None:
            if not self.hwnd or not self.ok:
                return
            with self._lock:
                data = self._data(NIF_INFO)
                data.szInfoTitle = title[:63]
                data.szInfo = message[:255]
                data.dwInfoFlags = NIIF.get(level, 1)
                ctypes.windll.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(data))

        def set_tooltip(self, text: str) -> None:
            self._tip = text
            if self.hwnd and self.ok:
                with self._lock:
                    ctypes.windll.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self._data(NIF_TIP)))
