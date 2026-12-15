"""Git pre-push hook installer.

``install_pre_push_hook(repo)`` writes ``.git/hooks/pre-push``, a POSIX shell script
that runs ``preship check`` and passes on its exit code, so ``git push`` is aborted
whenever a HIGH severity finding exists.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

HOOK_NAME = "pre-push"
BACKUP_NAME = "pre-push.backup"
#: Marker line used to recognise hooks written by PreShip (safe to overwrite).
HOOK_MARKER = "# >>> preship pre-push hook >>>"

_HOOK_TEMPLATE = """#!/bin/sh
{marker}
# Installed by `preship install-hook`. Re-run that command to update this file.
# Runs `preship check` before every push and aborts the push on HIGH severity findings.
# Emergency bypass (not recommended): git push --no-verify

PRESHIP_PYTHON={python}
REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"

echo "preship: scanning $REPO_ROOT before push..." >&2

if [ -x "$PRESHIP_PYTHON" ] && "$PRESHIP_PYTHON" -c "import preship" >/dev/null 2>&1; then
    "$PRESHIP_PYTHON" -m preship.cli check "$REPO_ROOT" --tracked-only
elif command -v preship >/dev/null 2>&1; then
    preship check "$REPO_ROOT" --tracked-only
else
    echo "preship: PreShip not found (tried $PRESHIP_PYTHON and 'preship' on PATH)." >&2
    echo "preship: install it with 'pip install preship-cli', or bypass once with 'git push --no-verify'." >&2
    exit 1
fi
status=$?

if [ "$status" -ne 0 ]; then
    echo "" >&2
    echo "preship: push blocked. Fix the HIGH severity findings above," >&2
    echo "preship: or mark intentional test fixtures with an inline 'preship: ignore' comment." >&2
fi
exit "$status"
"""


class HookInstallError(RuntimeError):
    """Raised when the pre-push hook cannot be installed."""


class NotAGitRepositoryError(HookInstallError):
    """Raised when the target directory is not the root of a git repository."""


def find_git_dir(repo_path: str | Path) -> Path:
    """Locate the git directory for ``repo_path``.

    Supports a normal ``.git/`` directory and ``.git`` *files* (worktrees, submodules)
    that contain ``gitdir: <path>``.
    """
    root = Path(repo_path).resolve()
    dot_git = root / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        content = dot_git.read_text(encoding="utf-8", errors="replace").strip()
        if content.startswith("gitdir:"):
            git_dir = Path(content[len("gitdir:"):].strip())
            if not git_dir.is_absolute():
                git_dir = root / git_dir
            if git_dir.is_dir():
                return git_dir.resolve()
        raise NotAGitRepositoryError(f"{dot_git} is not a valid 'gitdir:' pointer file.")
    raise NotAGitRepositoryError(
        f"{root} is not a git repository (no .git directory found). "
        "Run `git init` first, or pass the repository root path."
    )


def hooks_dir(repo_path: str | Path) -> Path:
    """Return the hooks directory. Linked worktrees share hooks with the main repo."""
    git_dir = find_git_dir(repo_path)
    commondir = git_dir / "commondir"
    if commondir.is_file():
        git_dir = (git_dir / commondir.read_text(encoding="utf-8").strip()).resolve()
    return git_dir / "hooks"


def hook_path(repo_path: str | Path) -> Path:
    """Path of the pre-push hook for ``repo_path``."""
    return hooks_dir(repo_path) / HOOK_NAME


def is_preship_hook(path: str | Path) -> bool:
    """True if ``path`` is a hook previously written by PreShip."""
    try:
        return HOOK_MARKER in Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def render_hook_script(python_executable: str | Path | None = None) -> str:
    """Render the hook script.

    The interpreter that ran the install is embedded as the first choice, so the hook
    still works when the virtualenv is not activated (e.g. pushing from a GUI client).
    ``preship`` on PATH is the fallback.
    """
    python = Path(python_executable or sys.executable).as_posix()
    return _HOOK_TEMPLATE.format(marker=HOOK_MARKER, python=shlex.quote(python))


def get_hooks_path_override(repo_path: str | Path) -> str | None:
    """Return ``core.hooksPath`` if set (e.g. by Husky); git would then ignore .git/hooks."""
    if shutil.which("git") is None:
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(Path(repo_path).resolve()), "config", "--get", "core.hooksPath"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    value = proc.stdout.strip()
    return value if proc.returncode == 0 and value else None


def _next_backup_path(hook: Path) -> Path:
    """``pre-push.backup``, or ``pre-push.backup.N`` so earlier backups are never overwritten."""
    candidate = hook.with_name(BACKUP_NAME)
    counter = 1
    while candidate.exists():
        candidate = hook.with_name(f"{BACKUP_NAME}.{counter}")
        counter += 1
    return candidate


def install_pre_push_hook(repo_path: str | Path = ".", python_executable: str | Path | None = None) -> Path:
    """Install (or update) the PreShip pre-push hook and return its path.

    - Raises ``NotAGitRepositoryError`` if ``repo_path`` is not a git repository.
    - A pre-existing hook not written by PreShip is moved to ``pre-push.backup`` first.
    - The script is written with LF line endings (required by ``sh``, also on Windows)
      and made executable with ``chmod 0o755``.
    """
    target = hook_path(repo_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    if target.exists() and not is_preship_hook(target):
        target.replace(_next_backup_path(target))

    target.write_text(render_hook_script(python_executable), encoding="utf-8", newline="\n")
    os.chmod(target, 0o755)
    return target
