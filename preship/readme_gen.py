"""README auditor & acknowledgements generator (Member B).

Public API
----------
- ``audit_readme(root_path)`` -> ``list[Finding]``
- ``update_acknowledgements(root_path, deps)`` -> ``bool``
- ``format_acknowledgements_block(deps)`` -> ``str``
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from preship.models import CATEGORY_README, Dependency, Finding

START_MARKER = "<!-- PRESHIP:START -->"
END_MARKER = "<!-- PRESHIP:END -->"
REQUIRED_SECTIONS: tuple[str, ...] = ("Setup", "Usage", "License", "Acknowledgements")

# Synonym keywords accepted for each required section heading (case-insensitive)
_SECTION_KEYWORDS: dict[str, tuple[str, ...]] = {
    "Setup": ("setup", "install", "installation", "getting started", "quickstart", "quick start"),
    "Usage": ("usage", "how to use", "commands", "cli", "examples"),
    "License": ("license", "licensing"),
    "Acknowledgements": (
        "acknowledgements",
        "acknowledgement",
        "acknowledgments",
        "acknowledgment",
        "credits",
        "attribution",
        "third-party",
        "third party",
    ),
}

_ATX_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_SETEXT_UNDERLINE_RE = re.compile(r"^\s{0,3}(?:=+|-+)\s*$")


def _find_readme_file(root: Path) -> Path | None:
    """Locate README.md in ``root`` (case-insensitive fallback on POSIX)."""
    exact = root / "README.md"
    if exact.is_file():
        return exact
    try:
        for entry in sorted(root.iterdir()):
            if entry.is_file() and entry.name.lower() == "readme.md":
                return entry
    except OSError:
        return None
    return None


def extract_markdown_headings(text: str) -> list[str]:
    """Extract Markdown heading titles while ignoring fenced code blocks."""
    headings: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    prev_nonempty = ""

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        fence_match = _FENCE_RE.match(line)
        if fence_match:
            token = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = token[0]
                fence_len = len(token)
            elif token[0] == fence_char and len(token) >= fence_len:
                in_fence = False
            prev_nonempty = ""
            continue

        if in_fence:
            continue

        atx = _ATX_HEADING_RE.match(line)
        if atx:
            headings.append(atx.group(1).strip())
            prev_nonempty = ""
            continue

        if prev_nonempty and _SETEXT_UNDERLINE_RE.match(line):
            headings.append(prev_nonempty)
            prev_nonempty = ""
            continue

        stripped = line.strip()
        prev_nonempty = stripped if stripped and not stripped.startswith(("|", ">", "-", "*", "<!--")) else ""

    return headings


def _section_is_present(section: str, headings: list[str]) -> bool:
    keywords = _SECTION_KEYWORDS.get(section, (section.lower(),))
    for heading in headings:
        low = heading.lower()
        for kw in keywords:
            if re.search(rf"\b{re.escape(kw)}\b", low):
                return True
    return False


def audit_readme(root_path: str | Path) -> list[Finding]:
    """Audit ``README.md`` existence and required sections."""
    root = Path(root_path)
    readme_file = _find_readme_file(root)
    if readme_file is None:
        return [
            Finding(
                file="README.md",
                line=0,
                category=CATEGORY_README,
                severity="HIGH",
                rule_id="MISSING_README",
                message=(
                    "README.md is missing. Create a README.md with Setup/Installation, "
                    "Usage, License, and Acknowledgements sections."
                ),
            )
        ]

    text = readme_file.read_text(encoding="utf-8", errors="replace")
    headings = extract_markdown_headings(text)
    findings: list[Finding] = []

    for section in REQUIRED_SECTIONS:
        if not _section_is_present(section, headings):
            hint = "Setup / Installation" if section == "Setup" else section
            findings.append(
                Finding(
                    file=readme_file.name,
                    line=0,
                    category=CATEGORY_README,
                    severity="MEDIUM",
                    rule_id="MISSING_README_SECTION",
                    message=(
                        f"{readme_file.name} is missing a '{hint}' section heading "
                        f"(e.g., '## {section}')."
                    ),
                )
            )

    return findings


def _escape_cell(value: str) -> str:
    return value.replace("|", "\\|").strip()


def format_acknowledgements_table(deps: Iterable[Dependency]) -> str:
    """Format dependencies as a Markdown table."""
    dep_list = list(deps)
    lines = [
        "| Package | Ecosystem | License |",
        "|---|---|---|",
    ]
    if not dep_list:
        lines.append("| _None_ | - | - |")
    else:
        for dep in dep_list:
            lic = dep.license if dep.license else "Unknown"
            lines.append(
                f"| {_escape_cell(dep.name)} | {_escape_cell(dep.ecosystem)} | {_escape_cell(lic)} |"
            )
    return "\n".join(lines)


def format_acknowledgements_block(deps: Iterable[Dependency]) -> str:
    """Render the full ``<!-- PRESHIP:START --> ... <!-- PRESHIP:END -->`` block."""
    return f"{START_MARKER}\n{format_acknowledgements_table(deps)}\n{END_MARKER}"


def update_acknowledgements(root_path: str | Path, deps: Iterable[Dependency]) -> bool:
    """Insert or update the third-party acknowledgements table in ``README.md``.

    - Replaces content between ``START_MARKER`` and ``END_MARKER`` idempotently if present.
    - Appends an ``## Acknowledgements`` section with markers if absent.
    - Returns ``False`` if ``README.md`` does not exist, ``True`` on successful write.
    """
    root = Path(root_path)
    readme_file = _find_readme_file(root)
    if readme_file is None:
        return False

    original = readme_file.read_text(encoding="utf-8", errors="replace")
    # Normalize CRLF -> LF internally so replacements and appends are completely deterministic
    normalized = original.replace("\r\n", "\n")
    block = format_acknowledgements_block(deps)

    start_idx = normalized.find(START_MARKER)
    end_idx = normalized.find(END_MARKER)

    if start_idx != -1 and end_idx != -1 and start_idx < end_idx:
        after_end = end_idx + len(END_MARKER)
        updated = normalized[:start_idx] + block + normalized[after_end:]
    else:
        base = normalized.rstrip()
        if base:
            updated = f"{base}\n\n## Acknowledgements\n\n{block}\n"
        else:
            updated = f"## Acknowledgements\n\n{block}\n"

    if not updated.endswith("\n"):
        updated += "\n"

    readme_file.write_text(updated, encoding="utf-8", newline="\n")
    return True
