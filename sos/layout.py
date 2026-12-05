"""Disposition en mosaïque (pure, sans Tk)."""

from __future__ import annotations

Rect = tuple[int, int, int, int]


def tile_layout(count: int, width: int, height: int, gap: int = 4, ratio: float = 0.55) -> list[Rect]:
    """Disposition « maître + pile » : une grande fenêtre à gauche, les autres empilées."""
    if count <= 0:
        return []
    if count == 1:
        return [(gap, gap, max(1, width - 2 * gap), max(1, height - 2 * gap))]
    master = int((width - 3 * gap) * ratio)
    side = width - 3 * gap - master
    rects: list[Rect] = [(gap, gap, max(1, master), max(1, height - 2 * gap))]
    stack = count - 1
    cell = (height - gap * (stack + 1)) // stack
    for index in range(stack):
        rects.append((2 * gap + master, gap + index * (cell + gap), max(1, side), max(1, cell)))
    return rects
