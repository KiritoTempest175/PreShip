"""Secret scanner: regex rules + Shannon entropy analysis.

Public API
----------
- ``scan_repository(root_path)`` -> ``list[Finding]``  (main entry point)
- ``scan_file(path, root_path=None)`` / ``scan_text(text, rel_path)``
- ``shannon_entropy(data)`` / ``mask_secret(value)``
- ``load_rules()`` / ``load_ignore_patterns(root)`` / ``is_path_ignored(rel, patterns)``
  / ``is_line_ignored(line)``

Everything runs 100% locally: no file contents or secrets ever leave the machine.
"""

from __future__ import annotations

import contextlib
import fnmatch
import json
import math
import os
import re
import shutil
import subprocess
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path

from preship.models import CATEGORY_SECRET, SEVERITY_RANK, Finding

IGNORE_FILENAME = ".preshipignore"

#: Directory names that are never scanned (dependencies, build output, VCS, caches).
SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn",
        "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
        ".tox", ".eggs", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    }
)
SKIP_DIR_GLOBS: tuple[str, ...] = ("*.egg-info",)
#: Files PreShip itself generates.
SKIP_FILES = frozenset({"preship-report.html"})
#: Lock files are full of integrity hashes, so only regex rules run on them (no entropy).
LOCK_FILES = frozenset(
    {
        "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
        "poetry.lock", "Pipfile.lock", "uv.lock", "composer.lock", "Cargo.lock",
        "Gemfile.lock", "go.sum",
    }
)

BINARY_SNIFF_BYTES = 1024
MAX_FILE_BYTES = 2 * 1024 * 1024  # Larger files are almost always generated/vendored.

# Inline suppression marker; works with any comment syntax (#, //, /* */, <!-- -->, --).
_INLINE_IGNORE_RE = re.compile(r"preship:\s*ignore", re.IGNORECASE)
_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://|^data:", re.IGNORECASE)
_WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_FILE_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,6}$")
_INTEGRITY_RE = re.compile(r"^sha(?:1|256|384|512)-", re.IGNORECASE)


# --------------------------------------------------------------------------- rules


@dataclass(frozen=True)
class SecretRule:
    id: str
    name: str
    severity: str
    regex: re.Pattern[str]
    secret_group: int
    skip_placeholders: bool
    remediation: str


@dataclass(frozen=True)
class FileRule:
    id: str
    name: str
    severity: str
    filename_regex: re.Pattern[str]
    exclude_regex: re.Pattern[str] | None
    remediation: str


@dataclass(frozen=True)
class EntropyConfig:
    rule_id: str
    name: str
    threshold: float
    min_length: int
    assignment_regex: re.Pattern[str]
    sensitive_name_regex: re.Pattern[str]
    severity_sensitive_name: str
    severity_other_name: str
    remediation: str


@dataclass(frozen=True)
class RuleSet:
    secret_rules: tuple[SecretRule, ...]
    file_rules: tuple[FileRule, ...]
    entropy: EntropyConfig
    placeholder_substrings: tuple[str, ...]
    placeholder_exact: frozenset[str]


def _compile(pattern: str, rule_id: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"rules.json: invalid regex for {rule_id}: {exc}") from exc


def _check_severity(severity: str, rule_id: str) -> str:
    if severity not in SEVERITY_RANK:
        raise ValueError(f"rules.json: invalid severity {severity!r} for {rule_id}")
    return severity


def parse_rules(data: dict) -> RuleSet:
    """Validate and compile a rules dictionary (the parsed contents of rules.json)."""
    seen: set[str] = set()

    def unique(rule_id: str) -> str:
        if rule_id in seen:
            raise ValueError(f"rules.json: duplicate rule id {rule_id!r}")
        seen.add(rule_id)
        return rule_id

    secret_rules = tuple(
        SecretRule(
            id=unique(r["id"]),
            name=r["name"],
            severity=_check_severity(r["severity"], r["id"]),
            regex=_compile(r["pattern"], r["id"]),
            secret_group=int(r.get("secret_group", 0)),
            skip_placeholders=bool(r.get("skip_placeholders", False)),
            remediation=r.get("remediation", ""),
        )
        for r in data["secret_rules"]
    )
    file_rules = tuple(
        FileRule(
            id=unique(r["id"]),
            name=r["name"],
            severity=_check_severity(r["severity"], r["id"]),
            filename_regex=_compile(r["filename_pattern"], r["id"]),
            exclude_regex=_compile(r["exclude_pattern"], r["id"]) if r.get("exclude_pattern") else None,
            remediation=r.get("remediation", ""),
        )
        for r in data.get("file_rules", [])
    )
    e = data["entropy"]
    entropy = EntropyConfig(
        rule_id=unique(e["rule_id"]),
        name=e["name"],
        threshold=float(e["threshold"]),
        min_length=int(e["min_length"]),
        assignment_regex=_compile(e["assignment_pattern"], e["rule_id"]),
        sensitive_name_regex=_compile(e["sensitive_name_pattern"], e["rule_id"]),
        severity_sensitive_name=_check_severity(e["severity_sensitive_name"], e["rule_id"]),
        severity_other_name=_check_severity(e["severity_other_name"], e["rule_id"]),
        remediation=e.get("remediation", ""),
    )
    placeholders = data.get("placeholders", {})
    return RuleSet(
        secret_rules=secret_rules,
        file_rules=file_rules,
        entropy=entropy,
        placeholder_substrings=tuple(s.lower() for s in placeholders.get("substrings", [])),
        placeholder_exact=frozenset(s.lower() for s in placeholders.get("exact", [])),
    )


def load_raw_rules() -> dict:
    """Return the bundled rules.json as a dict (works for editable and regular installs)."""
    text = resources.files("preship").joinpath("rules.json").read_text(encoding="utf-8")
    return json.loads(text)


@lru_cache(maxsize=1)
def _default_rules() -> RuleSet:
    return parse_rules(load_raw_rules())


def load_rules(path: str | Path | None = None) -> RuleSet:
    """Load compiled rules. With no argument, the bundled rules.json is used (cached)."""
    if path is None:
        return _default_rules()
    return parse_rules(json.loads(Path(path).read_text(encoding="utf-8")))


# --------------------------------------------------------------------------- helpers


def shannon_entropy(data: str) -> float:
    """Shannon entropy in bits per character: H(X) = -sum(p(x) * log2(p(x)))."""
    if not data:
        return 0.0
    length = len(data)
    return -sum((n / length) * math.log2(n / length) for n in Counter(data).values()) + 0.0


def mask_secret(value: str) -> str:
    """Mask a secret for display (keeps first/last 4 chars when len >= 16, e.g. ``AKIA****MPLE``)."""
    value = value.strip()
    if len(value) >= 16:
        return f"{value[:4]}****{value[-4:]}"
    if len(value) >= 8:
        return f"{value[:2]}****{value[-2:]}"
    return "****"


def is_placeholder(value: str, rules: RuleSet | None = None) -> bool:
    """True for obviously fake values such as ``your-api-key`` or ``********``."""
    rules = rules or load_rules()
    lowered = value.lower()
    if lowered in rules.placeholder_exact or len(set(value)) <= 2:
        return True
    return any(token in lowered for token in rules.placeholder_substrings)


def _looks_non_secret(value: str) -> bool:
    """Heuristics for high-entropy strings that are clearly not credentials."""
    if _URL_RE.search(value) or _INTEGRITY_RE.search(value):
        return True
    if value.startswith(("/", "./", "../", "~/")) or _WINDOWS_PATH_RE.search(value) or "\\" in value:
        return True
    # Relative file paths like "assets/img/logo.png" (base64 secrets rarely end in an extension).
    return "/" in value and bool(_FILE_EXT_RE.search(value))


def is_line_ignored(line: str) -> bool:
    """True if the line carries an inline ``preship: ignore`` suppression comment."""
    return bool(_INLINE_IGNORE_RE.search(line))


def load_ignore_patterns(root_path: str | Path) -> list[str]:
    """Read ``.preshipignore`` (gitignore-style globs; ``#`` comments and blanks skipped)."""
    ignore_file = Path(root_path) / IGNORE_FILENAME
    if not ignore_file.is_file():
        return []
    patterns = []
    for raw in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return patterns


def _pattern_matches(rel_path: str, pattern: str) -> bool:
    dir_only = pattern.endswith("/")
    pat = pattern.rstrip("/")
    anchored = pat.startswith("/") or "/" in pat
    pat = pat.lstrip("/")
    if not pat:
        return False
    variants = {pat}
    if "**/" in pat:  # let "a/**/b" also match "a/b"
        variants.add(pat.replace("**/", ""))
    parts = rel_path.split("/")
    # Directory-only patterns may only match parent directories, never the file itself.
    upto = len(parts) - 1 if dir_only else len(parts)
    for i in range(1, upto + 1):
        candidate = "/".join(parts[:i]) if anchored else parts[i - 1]
        if any(fnmatch.fnmatchcase(candidate, v) for v in variants):
            return True
    return False


def is_path_ignored(rel_path: str, patterns: Sequence[str]) -> bool:
    """Gitignore-style matching. Supports ``*``/``**``, ``dir/``, ``/anchored`` and ``!negation``.

    As in .gitignore, the last matching pattern wins.
    """
    rel_path = rel_path.replace("\\", "/")
    if rel_path.startswith("./"):
        rel_path = rel_path[2:]
    ignored = False
    for pattern in patterns:
        negate = pattern.startswith("!")
        if _pattern_matches(rel_path, pattern[1:] if negate else pattern):
            ignored = not negate
    return ignored


def _is_skipped_dir(name: str) -> bool:
    return name in SKIP_DIRS or any(fnmatch.fnmatchcase(name, g) for g in SKIP_DIR_GLOBS)


def _read_text(path: Path) -> str | None:
    """Return file text, or None for binary, oversized, or unreadable files."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:BINARY_SNIFF_BYTES]:
        return None
    return data.decode("utf-8-sig", errors="replace")


# --------------------------------------------------------------------------- scanning


def _scan_line(line: str, lineno: int, rel_path: str, rules: RuleSet, use_entropy: bool) -> list[Finding]:
    # Candidates: (severity_rank, rule_order, start, end, finding). When matches overlap
    # (e.g. a GitHub token that is also high-entropy), only the strongest one is kept.
    candidates: list[tuple[int, int, int, int, Finding]] = []

    for order, rule in enumerate(rules.secret_rules):
        for match in rule.regex.finditer(line):
            secret = match.group(rule.secret_group)
            if not secret or (rule.skip_placeholders and is_placeholder(secret, rules)):
                continue
            start, end = match.span(rule.secret_group)
            finding = Finding(
                file=rel_path,
                line=lineno,
                category=CATEGORY_SECRET,
                severity=rule.severity,
                rule_id=rule.id,
                message=f"{rule.name} detected: {mask_secret(secret)}. {rule.remediation}",
            )
            candidates.append((SEVERITY_RANK[rule.severity], order, start, end, finding))

    if use_entropy:
        ent = rules.entropy
        for match in ent.assignment_regex.finditer(line):
            name, value = match.group(1), match.group(2)
            if len(value) < ent.min_length or _looks_non_secret(value) or is_placeholder(value, rules):
                continue
            entropy = shannon_entropy(value)
            if entropy < ent.threshold:
                continue
            sensitive = bool(ent.sensitive_name_regex.search(name))
            severity = ent.severity_sensitive_name if sensitive else ent.severity_other_name
            start, end = match.span(2)
            finding = Finding(
                file=rel_path,
                line=lineno,
                category=CATEGORY_SECRET,
                severity=severity,
                rule_id=ent.rule_id,
                message=(
                    f"{ent.name} assigned to '{name}' looks like a secret "
                    f"(entropy {entropy:.2f}): {mask_secret(value)}. {ent.remediation}"
                ),
            )
            candidates.append((SEVERITY_RANK[severity], len(rules.secret_rules), start, end, finding))

    accepted: list[tuple[int, int, Finding]] = []
    for _, _, start, end, finding in sorted(candidates, key=lambda c: (-c[0], c[1])):
        if any(start < a_end and a_start < end for a_start, a_end, _ in accepted):
            continue
        accepted.append((start, end, finding))
    return [f for _, _, f in sorted(accepted, key=lambda a: a[0])]


def scan_text(text: str, rel_path: str, rules: RuleSet | None = None, *, use_entropy: bool = True) -> list[Finding]:
    """Scan text content line by line. ``rel_path`` is only used to label findings."""
    rules = rules or load_rules()
    findings: list[Finding] = []
    # Split on "\n" only so line numbers match git, grep, and editors.
    for lineno, line in enumerate(text.split("\n"), start=1):
        line = line.rstrip("\r")
        if not line.strip() or is_line_ignored(line):
            continue
        findings.extend(_scan_line(line, lineno, rel_path, rules, use_entropy))
    return findings


def check_sensitive_filename(rel_path: str, rules: RuleSet | None = None) -> list[Finding]:
    """File-level findings for files that should never be committed (e.g. ``.env``)."""
    rules = rules or load_rules()
    basename = rel_path.rsplit("/", 1)[-1]
    return [
        Finding(
            file=rel_path,
            line=0,
            category=CATEGORY_SECRET,
            severity=rule.severity,
            rule_id=rule.id,
            message=f"{rule.name} '{basename}' would be pushed. {rule.remediation}",
        )
        for rule in rules.file_rules
        if rule.filename_regex.search(basename)
        and not (rule.exclude_regex and rule.exclude_regex.search(basename))
    ]


def _scan_path(path: Path, rel_path: str, rules: RuleSet) -> list[Finding]:
    findings = check_sensitive_filename(rel_path, rules)
    text = _read_text(path)
    if text is not None:
        findings.extend(scan_text(text, rel_path, rules, use_entropy=path.name not in LOCK_FILES))
    return findings


def scan_file(path: str | Path, root_path: str | Path | None = None, rules: RuleSet | None = None) -> list[Finding]:
    """Scan one file. Finding paths are relative to ``root_path`` when given."""
    path = Path(path)
    rel_path = path.as_posix()
    if root_path is not None:
        with contextlib.suppress(ValueError):
            rel_path = path.resolve().relative_to(Path(root_path).resolve()).as_posix()
    return _scan_path(path, rel_path, rules or load_rules())


def _git_ignored(root: Path, rel_paths: Sequence[str]) -> set[str]:
    """Paths git would not push because .gitignore covers them (empty set outside git repos)."""
    if not rel_paths or shutil.which("git") is None:
        return set()
    payload = ("\0".join(rel_paths) + "\0").encode("utf-8")
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "check-ignore", "--stdin", "-z"],
            input=payload,
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    if proc.returncode not in (0, 1):  # 1 = nothing ignored; 128 = not a git repo
        return set()
    return {
        p.replace("\\", "/")
        for p in proc.stdout.decode("utf-8", errors="replace").split("\0")
        if p
    }


def _git_tracked_files(root: Path) -> list[str] | None:
    """Return tracked relative POSIX paths via ``git ls-files``, or None outside a git repo."""
    if shutil.which("git") is None:
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return [
        p.replace("\\", "/")
        for p in proc.stdout.decode("utf-8", errors="replace").split("\0")
        if p
    ]


def iter_repository_files(
    root_path: str | Path,
    ignore_patterns: Iterable[str] | None = None,
    *,
    tracked_only: bool = False,
) -> Iterator[tuple[str, Path]]:
    """Yield ``(rel_posix_path, absolute_path)`` for every file that should be scanned.

    Skips SKIP_DIRS, .preshipignore matches and, inside a git repo, files covered by
    .gitignore (they can never be pushed, so a local, ignored .env does not block pushes).
    When ``tracked_only`` is True inside a git repository, only tracked files are yielded.
    """
    root = Path(root_path).resolve()
    patterns = list(load_ignore_patterns(root) if ignore_patterns is None else ignore_patterns)

    if tracked_only:
        tracked = _git_tracked_files(root)
        if tracked is not None:
            for rel in sorted(set(tracked)):
                parts = rel.split("/")
                if any(_is_skipped_dir(d) for d in parts[:-1]) or parts[-1] in SKIP_FILES:
                    continue
                if is_path_ignored(rel, patterns):
                    continue
                full = root / rel
                if full.is_file():
                    yield rel, full
            return

    candidates: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not _is_skipped_dir(d))
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        for filename in sorted(filenames):
            if filename in SKIP_FILES:
                continue
            rel = filename if rel_dir == "." else f"{rel_dir}/{filename}"
            if not is_path_ignored(rel, patterns):
                candidates.append(rel)
    git_ignored = _git_ignored(root, candidates)
    for rel in candidates:
        if rel not in git_ignored:
            yield rel, root / rel


def scan_repository(root_path: str | Path = ".", *, tracked_only: bool = False) -> list[Finding]:
    """Scan a repository for leaked secrets and return findings sorted by file and line."""
    root = Path(root_path).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")
    rules = load_rules()
    findings: list[Finding] = []
    for rel, path in iter_repository_files(root, tracked_only=tracked_only):
        findings.extend(_scan_path(path, rel, rules))
    return sorted(findings, key=lambda f: (f.file, f.line, f.rule_id))


#: Alias matching the function name used in the Technical Blueprint.
scan_repo = scan_repository
