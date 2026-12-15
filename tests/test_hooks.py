"""Tests for preship.hooks."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

import preship.hooks as hooks_mod
from preship.cli import app
from preship.hooks import (
    HOOK_MARKER,
    NotAGitRepositoryError,
    find_git_dir,
    install_pre_push_hook,
    is_preship_hook,
)

runner = CliRunner()


def make_fake_git_repo(root: Path, *, with_hooks_dir: bool = True) -> Path:
    """Create a minimal .git directory layout in root."""
    git_dir = root / ".git"
    git_dir.mkdir(parents=True, exist_ok=True)
    if with_hooks_dir:
        (git_dir / "hooks").mkdir(exist_ok=True)
    return git_dir


def test_install_pre_push_hook_creates_executable_posix_script(tmp_path: Path) -> None:
    make_fake_git_repo(tmp_path)

    with patch("preship.hooks.os.chmod", wraps=os.chmod) as mock_chmod:
        installed = install_pre_push_hook(tmp_path)

    assert installed == (tmp_path / ".git" / "hooks" / "pre-push").resolve()
    assert installed.is_file()

    # Verify chmod(0o755) was invoked and executable permissions are set
    mock_chmod.assert_called_once_with(installed, 0o755)
    assert os.access(installed, os.X_OK)
    if sys.platform != "win32":
        assert bool(installed.stat().st_mode & stat.S_IXUSR)

    # Verify LF line endings (no CRLF that would break #!/bin/sh)
    raw_bytes = installed.read_bytes()
    assert b"\r\n" not in raw_bytes

    content = raw_bytes.decode("utf-8")
    assert content.startswith("#!/bin/sh\n")
    assert HOOK_MARKER in content
    assert "preship check" in content
    assert '-m preship.cli check "$REPO_ROOT" --tracked-only' in content
    assert 'preship check "$REPO_ROOT" --tracked-only' in content
    assert is_preship_hook(installed)


def test_install_hook_creates_hooks_subdir_if_missing(tmp_path: Path) -> None:
    make_fake_git_repo(tmp_path, with_hooks_dir=False)
    installed = install_pre_push_hook(tmp_path)
    assert installed.is_file()
    assert is_preship_hook(installed)


def test_backs_up_pre_existing_foreign_hook(tmp_path: Path) -> None:
    git_dir = make_fake_git_repo(tmp_path)
    existing_hook = git_dir / "hooks" / "pre-push"
    original_script = "#!/bin/sh\necho 'custom team hook'\nexit 0\n"
    existing_hook.write_text(original_script, encoding="utf-8", newline="\n")

    installed = install_pre_push_hook(tmp_path)
    backup = git_dir / "hooks" / "pre-push.backup"

    assert backup.is_file()
    assert backup.read_text(encoding="utf-8") == original_script
    assert is_preship_hook(installed)


def test_reinstalling_preship_hook_does_not_overwrite_foreign_backup(tmp_path: Path) -> None:
    git_dir = make_fake_git_repo(tmp_path)
    existing_hook = git_dir / "hooks" / "pre-push"
    original_script = "#!/bin/sh\necho 'original hook'\n"
    existing_hook.write_text(original_script, encoding="utf-8", newline="\n")

    # First install backs up foreign hook; second install updates PreShip hook in place
    install_pre_push_hook(tmp_path)
    install_pre_push_hook(tmp_path)

    backup = git_dir / "hooks" / "pre-push.backup"
    assert backup.read_text(encoding="utf-8") == original_script
    assert not (git_dir / "hooks" / "pre-push.backup.1").exists()


def test_multiple_foreign_hooks_get_numbered_backups(tmp_path: Path) -> None:
    git_dir = make_fake_git_repo(tmp_path)
    hook_file = git_dir / "hooks" / "pre-push"

    hook_file.write_text("#!/bin/sh\necho first\n", encoding="utf-8")
    install_pre_push_hook(tmp_path)

    # Replace with another foreign hook and install again
    hook_file.write_text("#!/bin/sh\necho second\n", encoding="utf-8")
    install_pre_push_hook(tmp_path)

    assert (git_dir / "hooks" / "pre-push.backup").read_text(encoding="utf-8") == "#!/bin/sh\necho first\n"
    assert (git_dir / "hooks" / "pre-push.backup.1").read_text(encoding="utf-8") == "#!/bin/sh\necho second\n"


def test_raises_clear_error_when_git_dir_missing(tmp_path: Path) -> None:
    with pytest.raises(NotAGitRepositoryError, match="not a git repository"):
        install_pre_push_hook(tmp_path)


def test_supports_gitfile_worktree_pointer(tmp_path: Path) -> None:
    real_git_dir = tmp_path / "actual_git_dir"
    (real_git_dir / "hooks").mkdir(parents=True)
    worktree = tmp_path / "worktree"
    worktree.mkdir()
    (worktree / ".git").write_text(f"gitdir: {real_git_dir.as_posix()}\n", encoding="utf-8")

    assert find_git_dir(worktree) == real_git_dir.resolve()
    installed = install_pre_push_hook(worktree)
    assert installed == (real_git_dir / "hooks" / "pre-push").resolve()
    assert installed.is_file()


def test_cli_install_hook_success_and_missing_git_error(tmp_path: Path) -> None:
    # Failing case: no .git directory
    fail = runner.invoke(app, ["install-hook", str(tmp_path)])
    assert fail.exit_code == 1
    assert "not a git repository" in " ".join(fail.output.split())

    # Passing case: valid .git directory
    make_fake_git_repo(tmp_path)
    ok = runner.invoke(app, ["install-hook", str(tmp_path)])
    assert ok.exit_code == 0
    assert "Installed" in " ".join(ok.output.split())
    assert (tmp_path / ".git" / "hooks" / "pre-push").is_file()


def test_cli_install_hook_wrapped_long_path_at_80_columns(tmp_path: Path) -> None:
    nested = tmp_path / ("a" * 45) / ("b" * 45)
    nested.mkdir(parents=True)

    fail = runner.invoke(app, ["install-hook", str(nested)], env={"COLUMNS": "80"})
    assert fail.exit_code == 1
    assert "not a git repository" in " ".join(fail.output.split())

    make_fake_git_repo(nested)
    ok = runner.invoke(app, ["install-hook", str(nested)], env={"COLUMNS": "80"})
    assert ok.exit_code == 0
    assert "Installed" in " ".join(ok.output.split())


@pytest.mark.skipif(shutil.which("git") is None, reason="git executable not available")
def test_end_to_end_git_push_blocked_on_secret_and_allowed_when_clean(tmp_path: Path) -> None:
    """Verify a real `git push` invokes the hook and blocks leaked AWS keys."""
    # Probe whether git hooks execute in this sandbox before asserting hook-driven blocks.
    probe_remote = tmp_path / "_probe_remote.git"
    probe_local = tmp_path / "_probe_local"
    subprocess.run(["git", "init", "--bare", "-q", str(probe_remote)], check=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(probe_local)], check=True)
    subprocess.run(["git", "-C", str(probe_local), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(probe_local), "config", "user.name", "PreShip Test"], check=True)
    subprocess.run(["git", "-C", str(probe_local), "remote", "add", "origin", str(probe_remote)], check=True)
    probe_hook = probe_local / ".git" / "hooks" / "pre-push"
    probe_hook.parent.mkdir(parents=True, exist_ok=True)
    probe_hook.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8", newline="\n")
    os.chmod(probe_hook, 0o755)
    (probe_local / "probe.txt").write_text("probe\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(probe_local), "add", "probe.txt"], check=True)
    subprocess.run(["git", "-C", str(probe_local), "commit", "-q", "-m", "probe"], check=True)
    probe = subprocess.run(
        ["git", "-C", str(probe_local), "push", "-u", "origin", "main"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode == 0:
        pytest.skip("git hooks are disabled in this environment")

    remote = tmp_path / "remote.git"
    local = tmp_path / "local"
    subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(local)], check=True)
    subprocess.run(["git", "-C", str(local), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(local), "config", "user.name", "PreShip Test"], check=True)
    subprocess.run(["git", "-C", str(local), "remote", "add", "origin", str(remote)], check=True)

    install_pre_push_hook(local, python_executable=hooks_mod.sys.executable)

    # Populate valid LICENSE and README.md so only the secret blocks the initial push
    (local / "LICENSE").write_text(
        "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy...",
        encoding="utf-8",
    )
    (local / "README.md").write_text(
        "# App\n\n## Setup\nInstall.\n\n## Usage\nRun.\n\n## License\nMIT.\n\n## Acknowledgements\nNone.\n",
        encoding="utf-8",
    )

    # Commit a fake AWS key assembled at runtime so this test file stays secret-free
    fake_aws = "".join(["AKIA", "IOSFODNN7EXAMPLE"])
    (local / "app.py").write_text(f'AWS_KEY = "{fake_aws}"\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(local), "add", "LICENSE", "README.md", "app.py"], check=True)
    subprocess.run(["git", "-C", str(local), "commit", "-q", "-m", "leaky commit"], check=True)

    blocked = subprocess.run(
        ["git", "-C", str(local), "push", "-u", "origin", "main"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert blocked.returncode != 0
    combined = blocked.stdout + blocked.stderr
    assert "push blocked" in combined or "AWS_ACCESS_KEY" in combined

    # Replace with clean code, leave an untracked scratch file with a fake key, and push again
    (local / "app.py").write_text('print("clean")\n', encoding="utf-8")
    (local / "scratch_untracked.py").write_text(f'SCRATCH = "{fake_aws}"\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(local), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(local), "commit", "--amend", "-q", "-m", "clean commit"], check=True)

    allowed = subprocess.run(
        ["git", "-C", str(local), "push", "-u", "origin", "main"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert allowed.returncode == 0, f"Expected clean push to pass, got:\n{allowed.stdout}\n{allowed.stderr}"
