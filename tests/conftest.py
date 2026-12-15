"""Shared pytest fixtures for PreShip tests."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolated_test_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Force deterministic 80-column Rich wrapping and isolate disk cache."""
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setenv("PRESHIP_CACHE_DIR", str(tmp_path / ".preship-cache"))
