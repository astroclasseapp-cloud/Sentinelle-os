"""Bounded literal-match rules; this deliberately is not a YARA implementation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


RULES_FILE = Path(__file__).with_name("rules.json")
MAX_RULES = 500
MAX_TERMS_PER_RULE = 20
MAX_TERM_BYTES = 256
_RULE_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\Z")
_SEVERITIES = {"Information", "Moyenne", "Élevée", "Critique"}


@dataclass(frozen=True)
class LocalRule:
    identifier: str
    name: str
    extensions: tuple[str, ...]
    all_of: tuple[bytes, ...]
    any_of: tuple[bytes, ...]
    severity: str
    score: int


@dataclass(frozen=True)
class RuleMatch:
    identifier: str
    name: str
    severity: str
    score: int
    reason: str


def _terms(value: object, rule_id: str, field: str) -> tuple[bytes, ...]:
    if not isinstance(value, list) or len(value) > MAX_TERMS_PER_RULE:
        raise ValueError(
            f"La règle {rule_id} doit fournir au plus {MAX_TERMS_PER_RULE} motifs « {field} »."
        )
    results: list[bytes] = []
    for term in value:
        if not isinstance(term, str) or not term:
            raise ValueError(f"Les motifs « {field} » de {rule_id} doivent être non vides.")
        encoded = term.encode("utf-8")
        if len(encoded) > MAX_TERM_BYTES:
            raise ValueError(
                f"Un motif de la règle {rule_id} dépasse {MAX_TERM_BYTES} octets."
            )
        results.append(encoded.lower())
    return tuple(results)


def load_local_rules(
    path: str | Path | None = None,
) -> tuple[LocalRule, ...]:
    rules_path = Path(path) if path is not None else RULES_FILE
    if not rules_path.exists():
        return ()
    try:
        document = json.loads(rules_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Impossible de lire les règles locales : {error}") from error
    if not isinstance(document, dict) or set(document) != {"rules"}:
        raise ValueError("Le fichier de règles doit contenir uniquement « rules ».")
    raw_rules = document["rules"]
    if not isinstance(raw_rules, list) or len(raw_rules) > MAX_RULES:
        raise ValueError(f"Le fichier ne peut pas dépasser {MAX_RULES} règles.")

    parsed: list[LocalRule] = []
    identifiers: set[str] = set()
    required_keys = {
        "id", "name", "extensions", "all_of", "any_of", "severity", "score"
    }
    for raw_rule in raw_rules:
        if not isinstance(raw_rule, dict) or set(raw_rule) != required_keys:
            raise ValueError("Chaque règle doit respecter le schéma documenté.")
        identifier = raw_rule["id"]
        name = raw_rule["name"]
        if not isinstance(identifier, str) or _RULE_ID.fullmatch(identifier) is None:
            raise ValueError("L'identifiant de règle doit être un nom court sûr.")
        if identifier in identifiers:
            raise ValueError(f"Identifiant de règle en double : {identifier}")
        identifiers.add(identifier)
        if not isinstance(name, str) or not name.strip() or len(name) > 100:
            raise ValueError(f"Le nom de la règle {identifier} est invalide.")
        extensions_value = raw_rule["extensions"]
        if (
            not isinstance(extensions_value, list)
            or len(extensions_value) > 32
            or not all(
                isinstance(extension, str)
                and re.fullmatch(r"\.[a-zA-Z0-9]{1,15}", extension)
                for extension in extensions_value
            )
        ):
            raise ValueError(f"Les extensions de la règle {identifier} sont invalides.")
        all_of = _terms(raw_rule["all_of"], identifier, "all_of")
        any_of = _terms(raw_rule["any_of"], identifier, "any_of")
        if not all_of and not any_of:
            raise ValueError(f"La règle {identifier} doit contenir au moins un motif.")
        severity = raw_rule["severity"]
        score = raw_rule["score"]
        if not isinstance(severity, str) or severity not in _SEVERITIES:
            raise ValueError(f"Le niveau de la règle {identifier} est invalide.")
        if type(score) is not int or not 0 <= score <= 100:
            raise ValueError(f"Le score de la règle {identifier} doit être entre 0 et 100.")
        parsed.append(
            LocalRule(
                identifier,
                name.strip(),
                tuple(extension.lower() for extension in extensions_value),
                all_of,
                any_of,
                severity,
                score,
            )
        )
    return tuple(parsed)


def match_local_rules(
    sample: bytes,
    extension: str,
    rules: Iterable[LocalRule],
    *,
    lowered: bool = False,
) -> tuple[RuleMatch, ...]:
    """``lowered=True`` indique que l'échantillon est déjà en minuscules."""
    if not lowered:
        sample = sample.lower()
    suffix = extension.lower()
    matches: list[RuleMatch] = []
    for rule in rules:
        if rule.extensions and suffix not in rule.extensions:
            continue
        if not all(term in sample for term in rule.all_of):
            continue
        if rule.any_of and not any(term in sample for term in rule.any_of):
            continue
        matches.append(
            RuleMatch(
                rule.identifier,
                rule.name,
                rule.severity,
                rule.score,
                f"Règle locale « {rule.name} » ({rule.identifier}) correspond aux motifs configurés.",
            )
        )
    return tuple(matches)
