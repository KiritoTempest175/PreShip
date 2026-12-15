"""Tests for preship.scanner.

Every fake credential below is assembled at runtime with ``fake()`` so this file never
contains a secret verbatim. That keeps ``preship check .`` clean on PreShip's own repo
without blanket-ignoring the tests/ folder.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from preship import scanner
from preship.cli import app
from preship.models import Finding
from preship.scanner import (
    is_line_ignored,
    is_path_ignored,
    is_placeholder,
    load_ignore_patterns,
    load_rules,
    mask_secret,
    scan_file,
    scan_repository,
    shannon_entropy,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def fake(*parts: str) -> str:
    """Join fragments so fake secrets never appear verbatim in this source file."""
    return "".join(parts)


AWS_KEY = fake("AKIA", "IOSFODNN7EXAMPLE")
AWS_SECRET = fake("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYzq81Lm4Nb2")  # 40 chars
GITHUB_PAT = fake("ghp", "_", "A1b2C3d4E5f6G7h8I9j0", "K1l2M3n4O5p6Q7r8")
GITHUB_FINE_PAT = fake("github", "_pat_", "11ABCDEFG0123456789abc", "_", ("Ab1" * 20)[:59])
OPENAI_KEY = fake("sk-", "proj-", "Ab1Cd2Ef3Gh4Ij5Kl6", "Mn7Op8Qr9St0Uv1Wx2")
ANTHROPIC_KEY = fake("sk-", "ant-", "api03-", "Ab1Cd2Ef3Gh4Ij5Kl6", "Mn7Op8Qr9St0Uv1Wx2")
STRIPE_LIVE = fake("sk_", "live_", "4eC39HqLyjWD", "arjtT1zdp7dc")
STRIPE_TEST = fake("sk_", "test_", "4eC39HqLyjWD", "arjtT1zdp7dc")
PRIVATE_KEY_HEADER = fake("-----BEGIN ", "RSA PRIVATE", " KEY-----")
ENTROPY_SECRET = fake("Zq8Lr2Vx9Nf4Tk7H", "w3Jm6Pd1Bc5Gy0Ys")  # 32 distinct chars, 5.0 bits
ALL_SECRETS = [
    AWS_KEY, AWS_SECRET, GITHUB_PAT, GITHUB_FINE_PAT, OPENAI_KEY,
    ANTHROPIC_KEY, STRIPE_LIVE, STRIPE_TEST, ENTROPY_SECRET,
]


def write(root: Path, rel: str, content: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8", newline="")
    return path


def rule_ids(findings: list[Finding]) -> list[str]:
    return [f.rule_id for f in findings]


# --------------------------------------------------------------------------- rules & helpers


def test_bundled_rules_load_and_cover_required_providers() -> None:
    rules = load_rules()
    ids = {r.id for r in rules.secret_rules} | {r.id for r in rules.file_rules} | {rules.entropy.rule_id}
    expected = {
        "AWS_ACCESS_KEY", "AWS_SECRET_KEY", "GITHUB_TOKEN", "GITHUB_FINE_GRAINED_PAT",
        "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "STRIPE_LIVE_KEY", "PRIVATE_KEY",
        "GENERIC_CREDENTIAL", "ENV_FILE_EXPOSED", "HIGH_ENTROPY_SECRET",
    }
    assert expected <= ids
    assert rules.entropy.threshold == 4.5
    assert rules.entropy.min_length == 20


def test_invalid_rules_are_rejected(tmp_path: Path) -> None:
    raw = scanner.load_raw_rules()
    raw["secret_rules"][0]["severity"] = "CRITICAL"
    with pytest.raises(ValueError, match="invalid severity"):
        scanner.parse_rules(raw)

    raw = scanner.load_raw_rules()
    raw["secret_rules"].append(dict(raw["secret_rules"][0]))
    with pytest.raises(ValueError, match="duplicate rule id"):
        scanner.parse_rules(raw)


@pytest.mark.parametrize(
    ("data", "expected"),
    [("", 0.0), ("aaaaaaaa", 0.0), ("ab", 1.0), ("abcd", 2.0), ("abcdefgh", 3.0)],
)
def test_shannon_entropy_known_values(data: str, expected: float) -> None:
    assert shannon_entropy(data) == pytest.approx(expected)


def test_shannon_entropy_separates_random_from_readable() -> None:
    assert shannon_entropy(ENTROPY_SECRET) >= 4.5
    assert shannon_entropy("this_is_a_readable_config_value") < 4.5


def test_mask_secret_never_reveals_full_value() -> None:
    assert mask_secret(AWS_KEY) == "AKIA****MPLE"
    assert mask_secret("abcdefghij") == "ab****ij"
    assert mask_secret("short") == "****"
    for secret in ALL_SECRETS:
        assert secret not in mask_secret(secret)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("your-api-key-here", True),
        ("********", True),
        ("${DB_PASSWORD}", True),
        ("Password", True),
        ("hunter2hunter2", False),
    ],
)
def test_is_placeholder(value: str, expected: bool) -> None:
    assert is_placeholder(value) is expected


# --------------------------------------------------------------------------- detection


def test_detects_aws_access_key_with_correct_location(tmp_path: Path) -> None:
    write(tmp_path, "src/config.py", f'import os\n\nAWS_ACCESS_KEY_ID = "{AWS_KEY}"\n')
    findings = scan_repository(tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert (f.file, f.line, f.category, f.severity, f.rule_id) == (
        "src/config.py", 3, "secret", "HIGH", "AWS_ACCESS_KEY",
    )
    assert "AKIA****MPLE" in f.message


@pytest.mark.parametrize(
    ("rule_id", "line"),
    [
        ("AWS_SECRET_KEY", f'aws_secret_access_key = "{AWS_SECRET}"'),
        ("GITHUB_TOKEN", f'GH = "{GITHUB_PAT}"'),
        ("GITHUB_TOKEN", fake('OAUTH = "gho', "_", "A1b2C3d4E5f6G7h8I9j0", 'K1l2M3n4O5p6Q7r8"')),
        ("GITHUB_FINE_GRAINED_PAT", f"export GH={GITHUB_FINE_PAT}"),
        ("OPENAI_API_KEY", f"client = OpenAI(api_key='{OPENAI_KEY}')"),
        ("ANTHROPIC_API_KEY", f'const anthropic = new Anthropic({{ apiKey: "{ANTHROPIC_KEY}" }});'),
        ("STRIPE_LIVE_KEY", f"stripe.api_key = '{STRIPE_LIVE}'"),
        ("STRIPE_TEST_KEY", f"STRIPE = '{STRIPE_TEST}'"),
        ("PRIVATE_KEY", PRIVATE_KEY_HEADER),
        ("PRIVATE_KEY", fake("-----BEGIN ", "OPENSSH PRIVATE", " KEY-----")),
    ],
)
def test_detects_each_provider_exactly_once(tmp_path: Path, rule_id: str, line: str) -> None:
    write(tmp_path, "leak.txt", line + "\n")
    findings = scan_repository(tmp_path)
    # Overlapping matches (e.g. the entropy rule) are de-duplicated: one finding per secret.
    assert rule_ids(findings) == [rule_id]
    assert findings[0].line == 1


def test_detects_private_key_block_in_pem_file(tmp_path: Path) -> None:
    write(tmp_path, "deploy/key.txt", f"{PRIVATE_KEY_HEADER}\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n")
    findings = scan_repository(tmp_path)
    assert rule_ids(findings) == ["PRIVATE_KEY"]
    assert findings[0].severity == "HIGH"


def test_detects_generic_hardcoded_credential_as_medium(tmp_path: Path) -> None:
    write(tmp_path, "settings.py", fake('DB_PASS', 'WORD = "hunter2', 'hunter2"\n'))
    findings = scan_repository(tmp_path)
    assert rule_ids(findings) == ["GENERIC_CREDENTIAL"]
    assert findings[0].severity == "MEDIUM"


@pytest.mark.parametrize("name", [".env", ".env.local", ".env.production"])
def test_detects_env_file(tmp_path: Path, name: str) -> None:
    write(tmp_path, name, "DB_HOST=localhost\nDEBUG=true\n")
    findings = scan_repository(tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert (f.file, f.line, f.severity, f.rule_id) == (name, 0, "HIGH", "ENV_FILE_EXPOSED")


def test_messages_mask_every_secret(tmp_path: Path) -> None:
    content = "\n".join(
        [
            f'AWS_ACCESS_KEY_ID = "{AWS_KEY}"',
            f'aws_secret_access_key = "{AWS_SECRET}"',
            f'GH = "{GITHUB_PAT}"',
            f'FINE = "{GITHUB_FINE_PAT}"',
            f'OPENAI = "{OPENAI_KEY}"',
            f'CLAUDE = "{ANTHROPIC_KEY}"',
            f'STRIPE = "{STRIPE_LIVE}"',
            f'STRIPE_T = "{STRIPE_TEST}"',
            f'SIGNING_SALT = "{ENTROPY_SECRET}"',
        ]
    )
    write(tmp_path, "all.py", content)
    findings = scan_repository(tmp_path)
    assert len(findings) == len(ALL_SECRETS)
    for finding in findings:
        for secret in ALL_SECRETS:
            assert secret not in finding.message
        assert "****" in finding.message


# --------------------------------------------------------------------------- entropy


def test_detects_high_entropy_unknown_secret_on_sensitive_assignment(tmp_path: Path) -> None:
    write(tmp_path, "app/settings.py", f'SIGNING_SALT = "{ENTROPY_SECRET}"\n')
    findings = scan_repository(tmp_path)
    assert rule_ids(findings) == ["HIGH_ENTROPY_SECRET"]
    assert findings[0].severity == "HIGH"
    assert "SIGNING_SALT" in findings[0].message


def test_high_entropy_on_neutral_name_is_medium(tmp_path: Path) -> None:
    write(tmp_path, "config.json", f'{{\n  "build_fingerprint": "{ENTROPY_SECRET}"\n}}\n')
    findings = scan_repository(tmp_path)
    assert rule_ids(findings) == ["HIGH_ENTROPY_SECRET"]
    assert (findings[0].line, findings[0].severity) == (2, "MEDIUM")


def test_entropy_skips_urls_paths_hashes_and_lockfiles(tmp_path: Path) -> None:
    url = fake("https://cdn.example.org/", "Zq8Lr2Vx9Nf4Tk7Hw3Jm6Pd1Bc5Gy0Ys")
    path = fake("assets/Zq8Lr2Vx9Nf4Tk7H/", "w3Jm6Pd1Bc5Gy0Ys.png")
    integrity = fake("sha512-", ENTROPY_SECRET, "AbCdEfGhIjKlMn==")
    write(
        tmp_path,
        "web.js",
        f'const endpoint = "{url}";\nconst logo = "{path}";\nconst sri = "{integrity}";\n',
    )
    write(tmp_path, "package-lock.json", f'{{\n  "signature": "{ENTROPY_SECRET}"\n}}\n')
    assert scan_repository(tmp_path) == []


def test_regex_match_wins_over_entropy_for_same_value(tmp_path: Path) -> None:
    write(tmp_path, "keys.py", f'aws_secret_access_key = "{AWS_SECRET}"\n')
    assert rule_ids(scan_repository(tmp_path)) == ["AWS_SECRET_KEY"]


# --------------------------------------------------------------------------- false positives


def test_clean_repository_has_zero_findings(tmp_path: Path) -> None:
    write(
        tmp_path,
        "app.py",
        "import os\n"
        'DB_PASSWORD = os.environ["DB_PASSWORD"]\n'
        'API_KEY = os.getenv("API_KEY")\n'
        "token = get_token()\n"
        'tokenizer = "bert-base-uncased-tokenizer-v2"\n'
        'request_id = "123e4567-e89b-12d3-a456-426614174000"\n'
        'checksum = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"\n'
        'if password == "":\n    raise ValueError("password required")\n',
    )
    write(
        tmp_path,
        "web/index.js",
        "const apiKey = process.env.API_KEY;\n"
        'const labels = { "password": "Password", "token": "Token" };\n'
        'const secret = "${SECRET_FROM_CI}";\n',
    )
    write(tmp_path, "config.yaml", 'api_key: "your-api-key-here"\npassword: "********"\n')
    write(tmp_path, "README.md", "# Demo\n\nSet `API_KEY` in your environment before running.\n")
    write(tmp_path, ".env.example", "API_KEY=your-api-key\nDB_PASSWORD=changeme\n")
    write(tmp_path, ".env.sample", "API_KEY=\n")
    assert scan_repository(tmp_path) == []


def test_env_example_and_sample_are_not_flagged(tmp_path: Path) -> None:
    write(tmp_path, ".env.example", "API_KEY=your-api-key\n")
    write(tmp_path, ".env.sample", "API_KEY=\n")
    write(tmp_path, ".env.template", "API_KEY=\n")
    assert scan_repository(tmp_path) == []


# --------------------------------------------------------------------------- ignores


@pytest.mark.parametrize(
    "line",
    [
        f'KEY = "{AWS_KEY}"  # preship: ignore',
        f'const key = "{AWS_KEY}"; // preship: ignore',
        f'key = "{AWS_KEY}" /* preship:ignore */',
        f"<!-- preship: ignore --> {AWS_KEY}",
        f"-- PRESHIP: IGNORE\nSELECT 1; -- {AWS_KEY} preship: ignore",
    ],
)
def test_inline_ignore_comments(tmp_path: Path, line: str) -> None:
    write(tmp_path, "fixture.txt", line + "\n")
    assert scan_repository(tmp_path) == []


def test_inline_ignore_only_affects_its_own_line(tmp_path: Path) -> None:
    write(tmp_path, "mixed.py", f'A = "{AWS_KEY}"  # preship: ignore\nB = "{AWS_KEY}"\n')
    findings = scan_repository(tmp_path)
    assert [(f.rule_id, f.line) for f in findings] == [("AWS_ACCESS_KEY", 2)]


def test_is_line_ignored() -> None:
    assert is_line_ignored("x = 1  # preship: ignore")
    assert is_line_ignored("x = 1  // Preship:Ignore")
    assert not is_line_ignored("x = 1  # preship")


def test_preshipignore_patterns(tmp_path: Path) -> None:
    leak = f'KEY = "{AWS_KEY}"\n'
    write(
        tmp_path,
        ".preshipignore",
        "# fixtures with intentionally fake keys\n\n"
        "fixtures/\n"
        "*.snap\n"
        "/root_only.py\n"
        "docs/**/*.md\n"
        "!fixtures/must_scan.py\n",
    )
    write(tmp_path, "fixtures/fake_keys.py", leak)
    write(tmp_path, "tests/fixtures/nested.py", leak)
    write(tmp_path, "fixtures/must_scan.py", leak)
    write(tmp_path, "ui/__snapshots__/view.snap", leak)
    write(tmp_path, "root_only.py", leak)
    write(tmp_path, "src/root_only.py", leak)
    write(tmp_path, "docs/guide/setup.md", leak)
    write(tmp_path, "docs/intro.md", leak)
    write(tmp_path, "app.py", leak)

    flagged = sorted(f.file for f in scan_repository(tmp_path))
    assert flagged == ["app.py", "fixtures/must_scan.py", "src/root_only.py"]


def test_load_ignore_patterns_skips_comments_and_blanks(tmp_path: Path) -> None:
    write(tmp_path, ".preshipignore", "# comment\n\n  build_output/  \n*.log\n")
    assert load_ignore_patterns(tmp_path) == ["build_output/", "*.log"]
    assert load_ignore_patterns(tmp_path / "missing") == []


@pytest.mark.parametrize(
    ("rel", "patterns", "expected"),
    [
        ("secrets/a.txt", ["secrets/"], True),
        ("secrets", ["secrets/"], False),  # dir-only pattern never matches a file
        ("a/b/c.pem", ["*.pem"], True),
        ("src/config.py", ["/config.py"], False),
        ("config.py", ["/config.py"], True),
        ("tests/data/x.py", ["tests/**/x.py"], True),
        ("tests/x.py", ["tests/**/x.py"], True),
        ("keep.pem", ["*.pem", "!keep.pem"], False),
        (".\\win\\path.txt", ["win/"], True),
        (".env", [".env"], True),
    ],
)
def test_is_path_ignored(rel: str, patterns: list[str], expected: bool) -> None:
    assert is_path_ignored(rel, patterns) is expected


def test_default_skip_directories(tmp_path: Path) -> None:
    leak = f'KEY = "{AWS_KEY}"\n'
    for folder in [".git", "node_modules/pkg", "__pycache__", ".venv/lib", "venv", "dist", "build", "pkg.egg-info"]:
        write(tmp_path, f"{folder}/leak.py", leak)
    write(tmp_path, "preship-report.html", leak)
    assert scan_repository(tmp_path) == []


# --------------------------------------------------------------------------- robustness


def test_binary_files_are_skipped_without_crashing(tmp_path: Path) -> None:
    write(tmp_path, "image.png", b"\x89PNG\r\n\x1a\n\x00\x00" + AWS_KEY.encode() + bytes(range(256)))
    write(tmp_path, "blob.bin", b"\x00" * 10 + AWS_KEY.encode())
    assert scan_repository(tmp_path) == []


def test_invalid_utf8_text_is_still_scanned(tmp_path: Path) -> None:
    write(tmp_path, "latin1.txt", b"caf\xe9 = 1\nKEY = '" + AWS_KEY.encode() + b"'\n")
    assert [(f.rule_id, f.line) for f in scan_repository(tmp_path)] == [("AWS_ACCESS_KEY", 2)]


def test_crlf_line_numbers(tmp_path: Path) -> None:
    write(tmp_path, "win.py", f'a = 1\r\nb = 2\r\nKEY = "{AWS_KEY}"\r\n')
    assert [f.line for f in scan_repository(tmp_path)] == [3]


def test_oversized_files_are_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanner, "MAX_FILE_BYTES", 64)
    write(tmp_path, "huge.txt", "x" * 100 + f'\nKEY = "{AWS_KEY}"\n')
    assert scan_repository(tmp_path) == []


def test_scan_file_uses_relative_paths(tmp_path: Path) -> None:
    target = write(tmp_path, "pkg/mod.py", f'KEY = "{AWS_KEY}"\n')
    assert [f.file for f in scan_file(target, root_path=tmp_path)] == ["pkg/mod.py"]


def test_scan_repository_rejects_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(NotADirectoryError):
        scan_repository(tmp_path / "does-not-exist")


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_gitignored_files_are_not_scanned_in_git_repo(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    write(tmp_path, ".gitignore", ".env\nlocal_settings.py\n")
    write(tmp_path, ".env", "DB_HOST=localhost\n")
    write(tmp_path, "local_settings.py", f'KEY = "{AWS_KEY}"\n')
    write(tmp_path, "app.py", f'KEY = "{AWS_KEY}"\n')
    findings = scan_repository(tmp_path)
    assert [(f.file, f.rule_id) for f in findings] == [("app.py", "AWS_ACCESS_KEY")]


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_tracked_only_skips_untracked_files_and_falls_back_outside_git(tmp_path: Path) -> None:
    git_repo = tmp_path / "repo"
    git_repo.mkdir()
    subprocess.run(["git", "init", "-q", str(git_repo)], check=True)
    write(git_repo, "tracked.py", f'KEY = "{AWS_KEY}"\n')
    write(git_repo, "scratch.py", f'SCRATCH = "{AWS_KEY}"\n')
    subprocess.run(["git", "-C", str(git_repo), "add", "tracked.py"], check=True)

    # Default scan catches both tracked and untracked files
    assert [f.file for f in scan_repository(git_repo)] == ["scratch.py", "tracked.py"]
    # tracked_only ignores untracked scratch file
    assert [f.file for f in scan_repository(git_repo, tracked_only=True)] == ["tracked.py"]

    # Non-git directory falls back to normal walk
    plain_dir = tmp_path / "plain"
    plain_dir.mkdir()
    write(plain_dir, "leak.py", f'KEY = "{AWS_KEY}"\n')
    assert [f.file for f in scan_repository(plain_dir, tracked_only=True)] == ["leak.py"]


def test_finding_rejects_invalid_values() -> None:
    with pytest.raises(ValueError):
        Finding("a.py", 1, "secret", "CRITICAL", "X", "msg")
    with pytest.raises(ValueError):
        Finding("a.py", -1, "secret", "HIGH", "X", "msg")
    f = Finding("a.py", 0, "secret", "HIGH", "X", "msg")
    assert f.is_blocking and f.location == "a.py"


# --------------------------------------------------------------------------- CLI + dogfooding

runner = CliRunner()


def test_cli_check_fails_on_high_findings(tmp_path: Path) -> None:
    write(tmp_path, "config.py", f'AWS_ACCESS_KEY_ID = "{AWS_KEY}"\n')
    result = runner.invoke(app, ["check", str(tmp_path)])
    out = " ".join(result.output.split())
    assert result.exit_code == 1
    assert "AWS_ACCESS_KEY" in out
    assert "FAIL" in out
    assert AWS_KEY not in result.output
    assert AWS_KEY not in out


def _write_compliant_docs(root: Path) -> None:
    write(
        root,
        "LICENSE",
        "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy...",
    )
    write(
        root,
        "README.md",
        "# Demo\n\n## Setup\nInstall.\n\n## Usage\nRun.\n\n## License\nMIT.\n\n## Acknowledgements\nThanks.\n",
    )


def test_cli_check_passes_on_clean_repo(tmp_path: Path) -> None:
    _write_compliant_docs(tmp_path)
    write(tmp_path, "app.py", "print('hello')\n")
    result = runner.invoke(app, ["check", str(tmp_path)])
    assert result.exit_code == 0
    assert "No issues found" in " ".join(result.output.split())


def test_cli_check_passes_with_only_medium_findings(tmp_path: Path) -> None:
    _write_compliant_docs(tmp_path)
    write(tmp_path, "settings.py", fake('DB_PASS', 'WORD = "hunter2', 'hunter2"\n'))
    result = runner.invoke(app, ["check", str(tmp_path)])
    assert result.exit_code == 0
    assert "GENERIC_CREDENTIAL" in " ".join(result.output.split())


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_cli_check_tracked_only_ignores_untracked_secret(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    _write_compliant_docs(tmp_path)
    write(tmp_path, "app.py", "print('ok')\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "LICENSE", "README.md", "app.py"], check=True)
    write(tmp_path, "untracked_scratch.py", f'KEY = "{AWS_KEY}"\n')

    full_res = runner.invoke(app, ["check", str(tmp_path), "--offline"])
    assert full_res.exit_code == 1

    tracked_res = runner.invoke(app, ["check", str(tmp_path), "--offline", "--tracked-only"])
    assert tracked_res.exit_code == 0


def test_preship_repository_itself_has_zero_findings() -> None:
    """Dogfooding: PreShip must pass its own audit cleanly with zero findings."""
    assert scan_repository(REPO_ROOT) == []
