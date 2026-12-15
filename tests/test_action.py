"""Tests validating GitHub Action inputs against the PreShip CLI."""

from __future__ import annotations

import re
from pathlib import Path

from typer.testing import CliRunner

from preship.cli import app

ACTION_YML = Path(__file__).resolve().parent.parent / "action.yml"
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _parse_action_inputs(path: Path) -> dict[str, dict[str, str]]:
    """Parse top-level ``inputs:`` entries from ``action.yml`` using stdlib only."""
    inputs: dict[str, dict[str, str]] = {}
    in_inputs = False
    current_input: str | None = None

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if indent == 0:
            in_inputs = stripped == "inputs:"
            current_input = None
            continue

        if not in_inputs:
            continue

        if indent == 2 and stripped.endswith(":"):
            current_input = stripped[:-1]
            inputs[current_input] = {}
        elif indent == 4 and current_input is not None and ":" in stripped:
            key, _, val = stripped.partition(":")
            inputs[current_input][key.strip()] = val.strip().strip("\"'")

    return inputs


def test_action_yml_declares_expected_inputs_and_defaults() -> None:
    inputs = _parse_action_inputs(ACTION_YML)
    assert set(inputs) == {"path", "offline", "html", "tracked-only", "no-cache"}
    assert inputs["path"]["default"] == "."
    for flag_input in ("offline", "html", "tracked-only", "no-cache"):
        assert inputs[flag_input]["required"] == "false"
        assert inputs[flag_input]["default"] == "false"


def test_action_yml_flag_inputs_match_preship_check_help() -> None:
    res = CliRunner().invoke(app, ["check", "--help"])
    assert res.exit_code == 0
    help_text = _ANSI_RE.sub("", res.output)

    inputs = _parse_action_inputs(ACTION_YML)
    for flag_input in ("offline", "html", "tracked-only", "no-cache"):
        assert flag_input in inputs
        assert f"--{flag_input}" in help_text
