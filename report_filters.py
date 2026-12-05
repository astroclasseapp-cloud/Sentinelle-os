"""Reusable in-memory filtering for scanner findings."""

from __future__ import annotations

from collections.abc import Iterable

from scanner import Finding


def filter_findings(
    findings: Iterable[Finding],
    *,
    query: str = "",
    severity: str = "Tous",
    layer: str = "Toutes",
) -> tuple[Finding, ...]:
    normalized_query = query.casefold().strip()
    return tuple(
        finding
        for finding in findings
        if (severity == "Tous" or finding.severity == severity)
        and (layer == "Toutes" or finding.layer == layer)
        and (
            not normalized_query
            or normalized_query
            in " ".join(
                (
                    finding.path,
                    finding.category,
                    finding.layer,
                    finding.reason,
                )
            ).casefold()
        )
    )
