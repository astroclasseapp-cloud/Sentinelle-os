"""Minimal Windows AMSI client for scanning script content in user mode."""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes


AMSI_RESULT_DETECTED = 0x8000
AMSI_RESULT_BLOCKED_BY_ADMIN_START = 0x4000
AMSI_RESULT_BLOCKED_BY_ADMIN_END = 0x4FFF


class AmsiError(OSError):
    pass


class AmsiSession:
    def __init__(self, app_name: str = "Sentinelle") -> None:
        if os.name != "nt":
            raise AmsiError("AMSI est disponible uniquement sous Windows.")

        try:
            self._amsi = ctypes.WinDLL("amsi.dll", use_last_error=True)
        except OSError as error:
            raise AmsiError(f"AMSI n'est pas disponible : {error}") from error

        self._amsi.AmsiInitialize.argtypes = [
            wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self._amsi.AmsiInitialize.restype = ctypes.c_long
        self._amsi.AmsiOpenSession.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self._amsi.AmsiOpenSession.restype = ctypes.c_long
        self._amsi.AmsiScanBuffer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.ULONG,
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_int),
        ]
        self._amsi.AmsiScanBuffer.restype = ctypes.c_long
        self._amsi.AmsiCloseSession.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self._amsi.AmsiCloseSession.restype = None
        self._amsi.AmsiUninitialize.argtypes = [ctypes.c_void_p]
        self._amsi.AmsiUninitialize.restype = None

        self._context = ctypes.c_void_p()
        self._session = ctypes.c_void_p()
        status = self._amsi.AmsiInitialize(app_name, ctypes.byref(self._context))
        if status < 0:
            raise AmsiError(f"AmsiInitialize a échoué (HRESULT 0x{status & 0xFFFFFFFF:08X}).")
        status = self._amsi.AmsiOpenSession(
            self._context, ctypes.byref(self._session)
        )
        if status < 0:
            self._amsi.AmsiUninitialize(self._context)
            self._context = ctypes.c_void_p()
            raise AmsiError(f"AmsiOpenSession a échoué (HRESULT 0x{status & 0xFFFFFFFF:08X}).")

    def scan(self, content: bytes, content_name: str) -> str:
        if not content:
            return "clean"
        buffer = ctypes.create_string_buffer(content, len(content))
        result = ctypes.c_int()
        status = self._amsi.AmsiScanBuffer(
            self._context,
            ctypes.cast(buffer, ctypes.c_void_p),
            len(content),
            content_name,
            self._session,
            ctypes.byref(result),
        )
        if status < 0:
            raise AmsiError(f"AmsiScanBuffer a échoué (HRESULT 0x{status & 0xFFFFFFFF:08X}).")
        if result.value >= AMSI_RESULT_DETECTED:
            return "malware"
        if AMSI_RESULT_BLOCKED_BY_ADMIN_START <= result.value <= AMSI_RESULT_BLOCKED_BY_ADMIN_END:
            return "blocked"
        return "clean"

    def close(self) -> None:
        if self._context:
            if self._session:
                self._amsi.AmsiCloseSession(self._context, self._session)
                self._session = ctypes.c_void_p()
            self._amsi.AmsiUninitialize(self._context)
            self._context = ctypes.c_void_p()

    def __enter__(self) -> "AmsiSession":
        return self

    def __exit__(self, _exc_type, _exc_value, _traceback) -> None:
        self.close()
