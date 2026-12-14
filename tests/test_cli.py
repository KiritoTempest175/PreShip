"""End-to-end CLI tests for preship.cli (Member B)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from preship import __version__
from preship.cli import app
from preship.models import Dependency
from preship.readme_gen import END_MARKER, START_MARKER

runner = CliRunner()

MIT_LICENSE = (
    "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy "
    "of this software and associated documentation files...\n"
)

CLEAN_README = (
    "# Sample Project\n\n"
    "## Setup\n`pip install .`\n\n"
    "## Usage\n`sample --help`\n\n"
    "## License\nMIT\n\n"
    "## Acknowledgements\n"
    f"{START_MARKER}\n"
    "| Package | Ecosystem | License |\n"
    "|---|---|---|\n"
    f"{END_MARKER}\n"
)


def make_clean_repo(root: Path) -> None:
    (root / "LICENSE").write_text(MIT_LICENSE, encoding="utf-8")
    (root / "README.md").write_text(CLEAN_README, encoding="utf-8")
    (root / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["typer>=0.12.0"]\n',
        encoding="utf-8",
    )
    (root / "app.py").write_text('def greet() -> str:\n    return "hello"\n', encoding="utf-8")


def test_cli_version() -> None:
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0
    assert __version__ in res.output


def test_cli_check_clean_repo_and_html_report_export(tmp_path: Path) -> None:
    make_clean_repo(tmp_path)
    report_file = tmp_path / "out" / "preship-report.html"

    res = runner.invoke(
        app,
        ["check", str(tmp_path), "--offline", "--html", str(report_file)],
        env={"COLUMNS": "140"},
    )
    assert res.exit_code == 0
    assert "PreShip Summary" in res.output
    assert "MIT" in res.output
    assert "No issues found" in res.output
    assert report_file.is_file()

    html_text = report_file.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "PASS" in html_text
    assert "typer" in html_text
    assert "MIT" in html_text


def test_cli_check_fails_when_license_missing(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text(CLEAN_README, encoding="utf-8")
    res = runner.invoke(app, ["check", str(tmp_path), "--offline"], env={"COLUMNS": "140"})
    assert res.exit_code == 1
    assert "MISSING_LICENSE" in res.output
    assert "FAIL" in res.output


def test_cli_check_fails_when_readme_missing(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text(MIT_LICENSE, encoding="utf-8")
    res = runner.invoke(app, ["check", str(tmp_path), "--offline"], env={"COLUMNS": "140"})
    assert res.exit_code == 1
    assert "MISSING_README" in res.output
    assert "FAIL" in res.output


def test_cli_check_fails_on_gpl_conflict_and_escapes_html(tmp_path: Path) -> None:
    make_clean_repo(tmp_path)
    report_file = tmp_path / "conflict-report.html"

    conflicting_deps = [Dependency("gpl<script>-pkg", "PyPI", "GPL-3.0")]
    with patch("preship.cli._collect_dependencies", return_value=conflicting_deps):
        res = runner.invoke(
            app,
            ["check", str(tmp_path), "--offline", "--html", str(report_file)],
            env={"COLUMNS": "160"},
        )

    assert res.exit_code == 1
    assert "LICENSE_CONFLICT" in res.output
    html_text = report_file.read_text(encoding="utf-8")
    assert "FAIL" in html_text
    assert "LICENSE_CONFLICT" in html_text
    # Ensure HTML report escapes user/manifest strings against XSS
    assert "<script>" not in html_text
    assert "gpl&lt;script&gt;-pkg" in html_text


def test_cli_fix_readme_updates_table_and_handles_missing_readme(tmp_path: Path) -> None:
    # Error path when README.md does not exist
    missing = runner.invoke(app, ["fix-readme", str(tmp_path), "--offline"])
    assert missing.exit_code == 1
    assert "README.md not found" in missing.output

    # Happy path
    make_clean_repo(tmp_path)
    ok = runner.invoke(app, ["fix-readme", str(tmp_path), "--offline"])
    assert ok.exit_code == 0
    assert "Updated" in ok.output

    readme_text = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert "| typer | PyPI | MIT |" in readme_text
