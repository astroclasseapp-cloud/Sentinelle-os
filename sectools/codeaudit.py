"""Audit de failles dans TON code (analyse statique) : secrets, injections, crypto faible.

C'est l'outil « hacker son propre logiciel pour trouver ses failles » : il lit le
code, il n'exécute rien et n'attaque aucun système.
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from pathlib import Path

EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".java", ".c", ".cpp", ".h", ".cs", ".go",
              ".rb", ".sh", ".ps1", ".bat", ".html", ".htm", ".sql", ".json", ".yml", ".yaml", ".env", ".ini", ".cfg"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".idea"}
MAX_FILE = 2 * 1024 * 1024
SEVERITY_ORDER = {"critique": 0, "haute": 1, "moyenne": 2, "basse": 3}


@dataclass(frozen=True)
class Issue:
    severity: str
    rule: str
    path: str
    line: int
    snippet: str
    advice: str


# (regex, gravité, règle, conseil, extensions concernées ou None)
RULES: tuple[tuple[re.Pattern[str], str, str, str, set[str] | None], ...] = (
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "critique", "clé privée dans le code",
     "Retire la clé du dépôt, révoque-la et régénère-en une ; stocke les secrets hors du code.", None),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "critique", "clé d'accès AWS",
     "Révoque la clé immédiatement ; utilise des variables d'environnement ou un coffre de secrets.", None),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "critique", "jeton GitHub",
     "Révoque le jeton sur GitHub et retire-le de l'historique.", None),
    (re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token)\b\s*[:=]\s*[\"'][^\"'\s]{6,}[\"']"),
     "haute", "secret écrit en dur", "Lis les secrets depuis l'environnement ou un fichier hors dépôt.", None),
    (re.compile(r"(?i)\b(?:mysql|postgres(?:ql)?|mongodb|redis|amqp)://[^\s:@/]+:[^\s@/]+@"), "haute",
     "identifiants dans une URL de connexion", "Sors les identifiants de l'URL (variables d'environnement).", None),
    (re.compile(r"\beval\s*\("), "haute", "eval()", "Évite eval : analyse les données avec un parseur sûr (JSON, ast.literal_eval).", {".py", ".js", ".ts", ".php", ".rb"}),
    (re.compile(r"\bos\.system\s*\("), "haute", "os.system", "Utilise subprocess.run([...]) sans shell et valide les arguments.", {".py"}),
    (re.compile(r"shell\s*=\s*True"), "haute", "subprocess avec shell=True", "Passe une liste d'arguments et shell=False.", {".py"}),
    (re.compile(r"\bpickle\.loads?\s*\("), "haute", "désérialisation pickle", "Pickle exécute du code : n'ouvre jamais de données non fiables ; préfère JSON.", {".py"}),
    (re.compile(r"\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?SafeLoader)"), "haute", "yaml.load non sûr", "Utilise yaml.safe_load.", {".py"}),
    (re.compile(r"verify\s*=\s*False"), "haute", "vérification TLS désactivée", "Ne désactive jamais la vérification des certificats.", {".py"}),
    (re.compile(r"(?i)\b(?:md5|sha1)\b\s*[(.]"), "moyenne", "hachage faible (MD5/SHA-1)", "Pour des mots de passe : argon2/bcrypt/scrypt ; sinon SHA-256 minimum.", None),
    (re.compile(r"\brandom\.(?:random|randint|choice|randrange)\s*\(.*(?:token|key|secret|pass|salt)", re.I), "moyenne", "aléa non cryptographique pour un secret", "Utilise le module secrets.", {".py"}),
    (re.compile(r"(?i)(?:execute|query|cursor\.execute)\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:%|\+|\.format))"), "haute", "requête SQL construite par concaténation (injection SQL)", "Utilise des requêtes paramétrées (?, %s) fournies par le pilote.", None),
    (re.compile(r"(?i)\"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\"\s*\+\s*\w"), "haute", "SQL concaténé", "Utilise des requêtes paramétrées.", {".js", ".ts", ".php", ".java", ".cs", ".go"}),
    (re.compile(r"\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML"), "moyenne", "insertion HTML brute (XSS possible)", "Utilise textContent ou échappe les données avant insertion.", {".js", ".ts", ".jsx", ".tsx", ".html", ".htm"}),
    (re.compile(r"\b(?:strcpy|strcat|gets|sprintf)\s*\("), "haute", "fonction C sans contrôle de taille", "Utilise strncpy/snprintf/fgets avec des tailles explicites.", {".c", ".cpp", ".h"}),
    (re.compile(r"(?i)\b(?:exec|system|passthru|shell_exec)\s*\(\s*\$_(?:GET|POST|REQUEST)"), "critique", "commande construite depuis une entrée utilisateur", "Ne passe jamais d'entrée brute à une commande.", {".php"}),
    (re.compile(r"(?i)\bdebug\s*=\s*True\b"), "moyenne", "mode debug activé", "Désactive le debug en production.", {".py"}),
    (re.compile(r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[\w.-]+"), "basse", "URL HTTP non chiffrée", "Passe en HTTPS.", None),
    (re.compile(r"(?i)\bchmod\s+(?:-R\s+)?7[0-7][0-7]\b|\b0o?777\b"), "moyenne", "permissions 777", "Donne les droits minimaux nécessaires.", None),
    (re.compile(r"(?i)Invoke-Expression|\biex\b\s+|DownloadString\s*\("), "haute", "exécution PowerShell dynamique", "Évite iex/DownloadString ; signe et vérifie les scripts.", {".ps1", ".bat"}),
)


def _python_checks(text: str, name: str) -> list[Issue]:
    issues: list[Issue] = []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return issues
    lines = text.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and (node.type is None) and all(isinstance(s, ast.Pass) for s in node.body):
            issues.append(Issue("basse", "except nu avec pass", name, node.lineno, lines[node.lineno - 1].strip()[:120],
                                "Ne masque pas les erreurs : journalise-les ou traite-les."))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "exec":
            issues.append(Issue("haute", "exec()", name, node.lineno, lines[node.lineno - 1].strip()[:120],
                                "Évite exec sur des données qui ne sont pas à toi."))
        if isinstance(node, ast.Assert):
            issues.append(Issue("basse", "assert utilisé pour un contrôle", name, node.lineno,
                                lines[node.lineno - 1].strip()[:120],
                                "Les assert disparaissent avec python -O : ne t'en sers pas pour la sécurité."))
    return issues


def audit_text(text: str, name: str) -> list[Issue]:
    suffix = Path(name).suffix.lower()
    issues: list[Issue] = []
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > 600:
            continue
        stripped = line.strip()
        if stripped.startswith(("#", "//", "*")) and "-----BEGIN" not in stripped and "AKIA" not in stripped:
            continue
        for pattern, severity, rule, advice, extensions in RULES:
            if extensions is not None and suffix not in extensions:
                continue
            if pattern.search(line):
                issues.append(Issue(severity, rule, name, number, stripped[:120], advice))
    if suffix == ".py":
        issues.extend(_python_checks(text, name))
    seen: set[tuple[str, int, str]] = set()
    unique = []
    for issue in issues:
        key = (issue.path, issue.line, issue.rule)
        if key not in seen:
            seen.add(key)
            unique.append(issue)
    return unique


def audit_path(target: str | os.PathLike[str], limit: int = 5000) -> tuple[list[Issue], int]:
    root = Path(target)
    files: list[Path] = []
    if root.is_file():
        files = [root]
    else:
        for current, directories, names in os.walk(root, followlinks=False):
            directories[:] = [d for d in directories if d not in SKIP_DIRS]
            files.extend(Path(current) / n for n in names if Path(n).suffix.lower() in EXTENSIONS or n == ".env")
            if len(files) > 20000:
                break
    issues: list[Issue] = []
    scanned = 0
    for path in files:
        try:
            if path.stat().st_size > MAX_FILE or path.is_symlink():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scanned += 1
        name = path.name if root.is_file() else path.relative_to(root).as_posix()
        issues.extend(audit_text(text, name))
        if len(issues) >= limit:
            break
    issues.sort(key=lambda i: (SEVERITY_ORDER[i.severity], i.path, i.line))
    return issues, scanned


def report(issues: list[Issue], scanned: int) -> str:
    counts = {level: sum(1 for i in issues if i.severity == level) for level in SEVERITY_ORDER}
    lines = [f"Audit : {scanned} fichier(s) analysé(s), {len(issues)} point(s) à vérifier "
             f"(critique {counts['critique']}, haute {counts['haute']}, moyenne {counts['moyenne']}, basse {counts['basse']})", ""]
    for issue in issues:
        lines.append(f"[{issue.severity.upper()}] {issue.rule} — {issue.path}:{issue.line}")
        lines.append(f"    {issue.snippet}")
        lines.append(f"    → {issue.advice}")
    lines.append("")
    lines.append("Analyse statique : elle signale des motifs risqués, pas des failles prouvées (faux positifs possibles).")
    return "\n".join(lines)
