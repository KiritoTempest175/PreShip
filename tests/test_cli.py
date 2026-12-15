"""End-to-end CLI tests for preship.cli."""

from __future__ import annotations

import json
import subprocess
import sys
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


def _norm(output: str) -> str:
    return " ".join(output.split())


def test_cli_version() -> None:
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0
    assert __version__ in _norm(res.output)


def test_cli_check_clean_repo_and_html_report_export(tmp_path: Path) -> None:
    make_clean_repo(tmp_path)
    report_file = tmp_path / "preship-report.html"

    res = runner.invoke(
        app,
        ["check", str(tmp_path), "--offline", "--html"],
    )
    out = _norm(res.output)
    assert res.exit_code == 0
    assert "PreShip Summary" in out
    assert "MIT" in out
    assert "No issues found" in out
    assert report_file.is_file()
    assert str(report_file.resolve()) in out

    html_text = report_file.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "PASS" in html_text
    assert "typer" in html_text
    assert "MIT" in html_text


def test_cli_check_html_out_overrides_default_destination(tmp_path: Path) -> None:
    make_clean_repo(tmp_path)
    custom_report = tmp_path / "out" / "custom.html"

    res = runner.invoke(
        app,
        ["check", str(tmp_path), "--offline", "--html", "--html-out", str(custom_report)],
    )
    out = _norm(res.output)
    assert res.exit_code == 0
    assert custom_report.is_file()
    assert not (tmp_path / "preship-report.html").exists()
    assert str(custom_report.resolve()) in out


def test_cli_check_fails_when_license_missing(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text(CLEAN_README, encoding="utf-8")
    res = runner.invoke(app, ["check", str(tmp_path), "--offline"])
    out = _norm(res.output)
    assert res.exit_code == 1
    assert "MISSING_LICENSE" in out
    assert "FAIL" in out


def test_cli_check_fails_when_readme_missing(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text(MIT_LICENSE, encoding="utf-8")
    res = runner.invoke(app, ["check", str(tmp_path), "--offline"])
    out = _norm(res.output)
    assert res.exit_code == 1
    assert "MISSING_README" in out
    assert "FAIL" in out


def test_cli_check_fails_on_gpl_conflict_and_escapes_html(tmp_path: Path) -> None:
    make_clean_repo(tmp_path)
    report_file = tmp_path / "conflict-report.html"

    conflicting_deps = [Dependency("gpl<script>-pkg", "PyPI", "GPL-3.0")]
    with patch("preship.cli._collect_dependencies", return_value=conflicting_deps):
        res = runner.invoke(
            app,
            ["check", str(tmp_path), "--offline", "--html-out", str(report_file)],
        )

    out = _norm(res.output)
    assert res.exit_code == 1
    assert "LICENSE_CONFLICT" in out
    assert str(report_file.resolve()) in out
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
    assert "README.md not found" in _norm(missing.output)

    # Happy path
    make_clean_repo(tmp_path)
    ok = runner.invoke(app, ["fix-readme", str(tmp_path), "--offline"])
    assert ok.exit_code == 0
    assert "Updated" in _norm(ok.output)

    readme_text = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert "| typer | PyPI | MIT |" in readme_text


def test_cli_no_cache_flag_accepted_on_check_and_fix_readme(tmp_path: Path) -> None:
    make_clean_repo(tmp_path)
    with patch("preship.cli.fetch_license_info", return_value=[Dependency("typer", "PyPI", "MIT")]) as mock_fetch:
        res_check = runner.invoke(app, ["check", str(tmp_path), "--offline", "--no-cache"])
        res_fix = runner.invoke(app, ["fix-readme", str(tmp_path), "--offline", "--no-cache"])

    assert res_check.exit_code == 0
    assert res_fix.exit_code == 0
    assert all(call.kwargs.get("use_cache") is False for call in mock_fetch.call_args_list)


def test_cli_check_json_clean_repo(tmp_path: Path) -> None:
    make_clean_repo(tmp_path)
    res = runner.invoke(app, ["check", str(tmp_path), "--offline", "--json"])
    assert res.exit_code == 0
    payload = json.loads(res.output)
    assert payload["repo_license"] == "MIT"
    assert payload["exit_code"] == 0
    assert payload["summary"] == {"high": 0, "medium": 0, "low": 0, "total": 0}
    assert payload["findings"] == []
    assert any(d["name"] == "typer" and d["license"] == "MIT" for d in payload["dependencies"])
    assert "html_report" not in payload


def test_cli_check_json_failing_repo_with_html(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text(CLEAN_README, encoding="utf-8")
    res = runner.invoke(app, ["check", str(tmp_path), "--offline", "--json", "--html"])
    assert res.exit_code == 1
    payload = json.loads(res.output)
    assert payload["repo_license"] is None
    assert payload["exit_code"] == 1
    assert payload["summary"]["high"] >= 1
    assert any(f["rule_id"] == "MISSING_LICENSE" for f in payload["findings"])
    report_file = tmp_path / "preship-report.html"
    assert report_file.is_file()
    assert payload["html_report"] == str(report_file.resolve())


def test_cli_check_auto_generates_and_opens_html_in_interactive_terminal(tmp_path: Path) -> None:
    make_clean_repo(tmp_path)
    report_file = tmp_path / "preship-report.html"

    with (
        patch("preship.cli._is_interactive_terminal", return_value=True),
        patch("preship.cli.webbrowser.open", return_value=True) as mock_open,
    ):
        res = runner.invoke(app, ["check", str(tmp_path), "--offline"])

    assert res.exit_code == 0
    assert report_file.is_file()
    mock_open.assert_called_once_with(report_file.resolve().as_uri())
    assert "Opened HTML report in your default browser." in _norm(res.output)


def test_cli_check_interactive_opt_outs_no_open_no_html_and_json(tmp_path: Path) -> None:
    dir_no_open = tmp_path / "no_open"
    dir_no_open.mkdir()
    make_clean_repo(dir_no_open)

    dir_no_html = tmp_path / "no_html"
    dir_no_html.mkdir()
    make_clean_repo(dir_no_html)

    dir_json = tmp_path / "json_only"
    dir_json.mkdir()
    make_clean_repo(dir_json)

    with (
        patch("preship.cli._is_interactive_terminal", return_value=True),
        patch("preship.cli.webbrowser.open", return_value=True) as mock_open,
    ):
        res_no_open = runner.invoke(app, ["check", str(dir_no_open), "--offline", "--no-open"])
        res_no_html = runner.invoke(app, ["check", str(dir_no_html), "--offline", "--no-html"])
        res_json = runner.invoke(app, ["check", str(dir_json), "--offline", "--json"])

    assert res_no_open.exit_code == 0
    assert (dir_no_open / "preship-report.html").is_file()

    assert res_no_html.exit_code == 0
    assert not (dir_no_html / "preship-report.html").exists()

    assert res_json.exit_code == 0
    assert not (dir_json / "preship-report.html").exists()
    payload = json.loads(res_json.output)
    assert "html_report" not in payload

    mock_open.assert_not_called()


def test_cli_check_explicit_open_flag_generates_and_opens_report(tmp_path: Path) -> None:
    make_clean_repo(tmp_path)
    report_file = tmp_path / "preship-report.html"

    with patch("preship.cli.webbrowser.open", return_value=True) as mock_open:
        res = runner.invoke(app, ["check", str(tmp_path), "--offline", "--open"])

    assert res.exit_code == 0
    assert report_file.is_file()
    mock_open.assert_called_once_with(report_file.resolve().as_uri())


def test_cli_help_command_lists_all_commands() -> None:
    res = runner.invoke(app, ["help"], env={"COLUMNS": "160"})
    assert res.exit_code == 0
    out = _norm(res.output)
    assert "PreShip Command Guide" in out
    expected_commands = (
        "preship check",
        "preship check path/to/repo --offline",
        "preship check --tracked-only",
        "preship check --no-cache",
        "preship check --html",
        "preship check --html-out custom.html",
        "preship check --open / --no-open",
        "preship check --no-html",
        "preship check --json",
        "preship install-hook",
        "preship fix-readme",
        "preship fix-readme --offline --no-cache",
        "preship help",
        "preship --version",
    )
    cursor = -1
    for expected in expected_commands:
        idx = out.find(expected, cursor + 1)
        assert idx > cursor, f"Missing or out-of-order command in `preship help`: {expected!r}"
        cursor = idx


def test_python_m_preship_runs_from_other_folder_with_spaces(tmp_path: Path) -> None:
    project_dir = tmp_path / "My External Project"
    project_dir.mkdir()
    make_clean_repo(project_dir)

    version_proc = subprocess.run(
        [sys.executable, "-m", "preship", "--version"],
        cwd=project_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert version_proc.returncode == 0
    assert __version__ in version_proc.stdout

    help_proc = subprocess.run(
        [sys.executable, "-m", "preship", "help"],
        cwd=project_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert help_proc.returncode == 0
    assert "PreShip Command Guide" in _norm(help_proc.stdout)

    check_proc = subprocess.run(
        [sys.executable, "-m", "preship", "check", "--offline", "--no-html", "--json"],
        cwd=project_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert check_proc.returncode == 0
    payload = json.loads(check_proc.stdout)
    assert payload["exit_code"] == 0
    assert Path(payload["repository"]).resolve() == project_dir.resolve()
