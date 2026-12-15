"""Tests for preship.readme_gen."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from preship.cli import app
from preship.models import Dependency
from preship.readme_gen import (
    END_MARKER,
    START_MARKER,
    audit_readme,
    update_acknowledgements,
)


def test_audit_readme_flags_missing_file_as_high(tmp_path: Path) -> None:
    findings = audit_readme(tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert (f.file, f.category, f.severity, f.rule_id) == (
        "README.md",
        "readme",
        "HIGH",
        "MISSING_README",
    )


def test_audit_readme_passes_when_all_required_sections_present(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text(
        "# Cool Project\n\n"
        "## Installation\n`pip install .`\n\n"
        "## Usage\n`cool run`\n\n"
        "## License\nMIT\n\n"
        "## Acknowledgements\nBuilt with Typer and Rich.\n",
        encoding="utf-8",
    )
    assert audit_readme(tmp_path) == []


def test_audit_readme_flags_missing_sections_and_ignores_code_fences(tmp_path: Path) -> None:
    # The bash comments inside ```bash must NOT count as ## Usage or ## License headings
    (tmp_path / "README.md").write_text(
        "# Incomplete Project\n\n"
        "## Setup\n"
        "```bash\n"
        "# Usage\n"
        "# License\n"
        "pip install -e .\n"
        "```\n",
        encoding="utf-8",
    )
    findings = audit_readme(tmp_path)
    assert len(findings) == 3
    assert all(f.severity == "MEDIUM" and f.rule_id == "MISSING_README_SECTION" for f in findings)
    combined = " ".join(f.message for f in findings)
    assert "Usage" in combined
    assert "License" in combined
    assert "Acknowledgements" in combined


def test_audit_readme_flags_missing_acknowledgements_as_non_blocking_medium(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text(
        "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy...",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text(
        "# App\n\n## Setup\nInstall.\n\n## Usage\nRun.\n\n## License\nMIT\n",
        encoding="utf-8",
    )
    findings = audit_readme(tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert (f.category, f.severity, f.rule_id) == ("readme", "MEDIUM", "MISSING_README_SECTION")
    assert "Acknowledgements" in f.message

    result = CliRunner().invoke(app, ["check", str(tmp_path), "--offline"])
    assert result.exit_code == 0
    assert "MISSING_README_SECTION" in " ".join(result.output.split())


def test_update_acknowledgements_replaces_between_markers_and_is_idempotent(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(
        "# Demo — UTF-8 Rocket 🚀\n\n"
        "## Acknowledgements\n\n"
        f"{START_MARKER}\n"
        "old stale content\n"
        f"{END_MARKER}\n\n"
        "Footer note.\n",
        encoding="utf-8",
    )
    deps = [
        Dependency("typer", "PyPI", "MIT"),
        Dependency("httpx", "PyPI", "BSD-3-Clause"),
        Dependency("react", "npm", "MIT"),
    ]

    assert update_acknowledgements(tmp_path, deps) is True
    first_pass = readme.read_text(encoding="utf-8")

    assert "old stale content" not in first_pass
    assert "| Package | Ecosystem | License |" in first_pass
    assert "| typer | PyPI | MIT |" in first_pass
    assert "| httpx | PyPI | BSD-3-Clause |" in first_pass
    assert "| react | npm | MIT |" in first_pass
    assert "Footer note." in first_pass
    assert "🚀" in first_pass

    # Second run must produce byte-for-byte identical content
    assert update_acknowledgements(tmp_path, deps) is True
    second_pass = readme.read_text(encoding="utf-8")
    assert second_pass == first_pass
    assert second_pass.count(START_MARKER) == 1
    assert second_pass.count(END_MARKER) == 1


def test_update_acknowledgements_appends_section_when_markers_missing(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text("# Minimal Repo\n\n## Setup\nInstall.\n", encoding="utf-8")
    deps = [Dependency("rich", "PyPI", "MIT")]

    assert update_acknowledgements(tmp_path, deps) is True
    first = readme.read_text(encoding="utf-8")
    assert "## Acknowledgements" in first
    assert START_MARKER in first
    assert END_MARKER in first
    assert "| rich | PyPI | MIT |" in first

    # Running again updates between the newly added markers rather than appending twice
    assert update_acknowledgements(tmp_path, deps) is True
    second = readme.read_text(encoding="utf-8")
    assert second == first
    assert second.count("## Acknowledgements") == 1


def test_update_acknowledgements_returns_false_when_readme_missing(tmp_path: Path) -> None:
    assert update_acknowledgements(tmp_path, [Dependency("typer", "PyPI", "MIT")]) is False
