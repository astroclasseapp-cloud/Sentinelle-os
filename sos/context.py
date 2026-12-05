"""Contexte transmis à chaque application de l'OS."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .config import OsConfig
from .kernel import Kernel, Process


@dataclass
class AppContext:
    desktop: Any
    kernel: Kernel
    config: OsConfig
    window: Any = None
    process: Process | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def close(self) -> None:
        if self.window is not None:
            self.window.close_now()

    def set_title(self, title: str) -> None:
        if self.window is not None:
            self.window.set_title(title)

    def notify(self, message: str) -> None:
        self.desktop.notify(message)
