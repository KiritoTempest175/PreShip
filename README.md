# PreShip

> **Ship code, not secrets.** A pre-push safety net that blocks leaked credentials, audits open-source license compliance, and auto-generates README acknowledgements before your code reaches GitHub.

[![CI](https://github.com/KiritoTempest175/PreShip/actions/workflows/preship.yml/badge.svg)](https://github.com/KiritoTempest175/PreShip/actions/workflows/preship.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Track](https://img.shields.io/badge/AWS%20x%20IEEE%20HACKDAY-Track%202-orange)

PreShip (`preship`) is an installable Python CLI and a reusable GitHub Action. It runs locally as a `git push` guard and remotely on every Pull Request.

---

## Problem Statement

Students, hackathon teams, and small engineering teams push to public repositories under tight deadlines. Three mistakes keep happening:

1. **Accidental secret leaks.** AWS keys, GitHub tokens, OpenAI/Stripe keys, private keys, and `.env` files get pushed publicly. Bots scrape GitHub for credentials within minutes.
2. **License non-compliance.** Repos ship without a recognized `LICENSE`, or pull in dependencies whose licenses conflict with the project's (for example, a GPL dependency inside an MIT project).
3. **Incomplete documentation.** READMEs skip setup and usage steps and rarely credit third-party libraries.

## Solution & Key Features

| Feature | What it does |
|---|---|
| **Secret scanning** | Regex rules for AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, and private keys, plus **Shannon entropy analysis** that catches unknown high-entropy secrets on assignment lines. Flags committed `.env` files. Secrets are always **masked** in output (`AKIA****MPLE`). |
| **Ignore rules** | A gitignore-style `.preshipignore` file and inline `preship: ignore` comments that work in any language (`#`, `//`, `/* */`, `<!-- -->`). Files covered by `.gitignore` are skipped automatically because they can never be pushed. |
| **License auditing** | Detects the repo `LICENSE` type and checks Python (`requirements.txt`, `pyproject.toml`) and Node.js (`package.json`) dependency licenses for conflicts. |
| **Automated README attribution** | `preship fix-readme` audits required README sections and writes a dependency/license table between `PRESHIP` markers. |
| **Pre-push hook** | `preship install-hook` makes every `git push` run `preship check` and blocks the push on HIGH severity findings. |
| **GitHub Action** | A composite `action.yml` runs the same audit on every push and Pull Request. |
| **HTML report** | Running `preship check` in an interactive terminal automatically exports and opens `preship-report.html` (skipped in CI, git hooks, and `--json`; use `--no-open` or `--no-html` to opt out). |

**Language agnostic:** secret scanning, ignore rules, license detection, README checks, and the git hook work on repositories in *any* language. Only dependency parsing is ecosystem-specific (Python and Node.js for the MVP).

**Private by design:** all scanning runs 100% locally. Source code and detected secrets never leave your machine.

### Project Status

| Component | Owner | Status |
|---|---|---|
| Shared models (`models.py`) | Muhammad Huzaifa Zaman | Done |
| Secret scanner + rules (`scanner.py`, `rules.json`) | Muhammad Huzaifa Zaman | Done |
| Pre-push hook (`hooks.py`) | Muhammad Huzaifa Zaman | Done |
| HTML report (`html_report.py`, `--html`) | Muhammad Huzaifa Zaman | Done |
| CLI `check` / `install-hook` / `fix-readme` (`cli.py`) | Muhammad Ijlal Asif | Done |
| License auditor (`licenses.py`) | Muhammad Ijlal Asif | Done |
| README auditor / `fix-readme` (`readme_gen.py`) | Muhammad Ijlal Asif | Done |
| GitHub Action (`action.yml`) | Muhammad Ijlal Asif | Done |

## Technology Stack

| Component | Technology | Why |
|---|---|---|
| Runtime | Python 3.10+ | Modern typing, available on every CI runner |
| CLI framework | [Typer](https://typer.tiangolo.com/) | Type-safe commands, automatic `--help` |
| Terminal UI | [Rich](https://rich.readthedocs.io/) | Color-coded tables and panels |
| HTTP client | [httpx](https://www.python-httpx.org/) | Timeout-safe PyPI/npm license lookups |
| Packaging | setuptools + `pyproject.toml` | `pip install` gives you a global `preship` command |
| Testing | pytest | Isolated `tmp_path` fixtures |
| CI/CD | GitHub Composite Action | No Docker build overhead |

## Architecture

A thin CLI orchestrates independent engines. Every engine returns `list[Finding]` (defined in `models.py`), so the two team members could build in parallel without coupling.

```mermaid
flowchart LR
    U["Developer / CI"] -->|"preship check"| CLI["cli.py (Typer + Rich)"]
    H["pre-push hook (hooks.py)"] -->|"runs"| CLI
    CLI --> S["scanner.py + rules.json"]
    CLI --> L["licenses.py"]
    CLI --> R["readme_gen.py"]
    S --> F["list of Finding (models.py)"]
    L --> F
    R --> F
    F --> T["Terminal table"]
    F --> X["preship-report.html"]
    F -->|"any HIGH"| E["exit 1: push blocked"]
```

| Module | Responsibility |
|---|---|
| `preship/models.py` | `Finding(file, line, category, severity, rule_id, message)`, `Dependency`, `AuditReport` |
| `preship/rules.json` | Secret regexes, sensitive-file rules, entropy settings, placeholder filters |
| `preship/scanner.py` | File discovery, ignore handling, regex and entropy scanning, secret masking |
| `preship/hooks.py` | Installs the POSIX `pre-push` hook and backs up any existing hook |
| `preship/licenses.py` | LICENSE detection, manifest parsing, registry lookups, conflict matrix |
| `preship/readme_gen.py` | README section audit and acknowledgements table writer |
| `preship/cli.py` | `check`, `install-hook`, `fix-readme` commands and exit codes |
| `action.yml` | Reusable GitHub Composite Action |

### How secret detection works

1. **Discovery.** PreShip walks the repo and skips `.git/`, `node_modules/`, `__pycache__/`, `.venv/`, `venv/`, `dist/`, `build/`, binary files (null byte in the first 1 KB), files larger than 2 MB, `.preshipignore` matches, and (inside a git repo) anything covered by `.gitignore`.
2. **Regex rules.** Every line is checked against the rules in `rules.json`.
3. **Entropy.** Quoted values of 20+ characters on assignment lines (`KEY = "..."`, `"token": "..."`) with Shannon entropy of 4.5 bits/char or more are flagged. If the variable name sounds sensitive (`key`, `secret`, `token`, `auth`...), the finding is HIGH; otherwise MEDIUM. URLs, file paths, integrity hashes, lock files, and obvious placeholders are skipped.
4. **De-duplication.** If several rules match the same characters, only the strongest finding is reported.

| Severity | Meaning | Blocks push? |
|---|---|---|
| HIGH | Real credential formats, `.env` files, private keys, high-entropy secrets in sensitive variables | Yes |
| MEDIUM | Generic hardcoded passwords/tokens, Stripe *test* keys, high-entropy strings in non-sensitive variables | No |
| LOW | Informational | No |

## Setup & Installation

Requires **Python 3.10+** and **git**.

Install from PyPI (recommended globally with `pipx`, or via `pip`):

```bash
pipx install preship-cli
# or
pip install preship-cli
```

> **Windows Note:** If `'preship' is not recognized` when running from other project folders, a non-admin `pip install` likely placed `preship.exe` in your user `Scripts` folder. Find it with:
> ```powershell
> python -c "import sysconfig; print(sysconfig.get_path('scripts', 'nt_user'))"
> ```
> Add that folder to your User `PATH` and open a new terminal, or run `python -m preship check` from any folder right away.

Or install directly from GitHub:

```bash
pip install git+https://github.com/KiritoTempest175/PreShip.git
```

Or clone and install locally in editable mode:

```bash
git clone https://github.com/KiritoTempest175/PreShip.git
cd PreShip
python -m venv .venv
# macOS/Linux:  source .venv/bin/activate
# Windows:      .venv\Scripts\activate
pip install -e .        # or pip install -e ".[dev]" for testing & build tools
```

## Usage

```bash
preship check                              # Audit current repo; exits 1 on HIGH findings
preship check path/to/repo --offline       # Audit using local metadata + cache only (no network)
preship check --tracked-only               # Scan only git-tracked files (skips untracked scratch files)
preship check --no-cache                   # Bypass the 7-day on-disk license cache
preship check --html                       # Export preship-report.html in target dir
preship check --html-out custom.html       # Override the HTML report destination
preship check --open / --no-open           # Force-open or skip auto-opening HTML in browser
preship check --no-html                    # Skip generating preship-report.html
preship check --json                       # Emit machine-readable JSON for CI/tooling
preship install-hook                       # Block `git push` when HIGH findings exist
preship fix-readme                         # Generate/update the README acknowledgements table
preship fix-readme --offline --no-cache    # Update README without network or license cache
preship help                               # Show all commands with one-line descriptions
preship --version
```

### Pre-push hook

```bash
preship install-hook
git push        # PreShip runs first; the push is aborted if a HIGH finding exists
```

- The hook runs `preship check "$REPO_ROOT" --tracked-only`, so untracked scratch files do not block a push.
- An existing, non-PreShip `pre-push` hook is saved as `.git/hooks/pre-push.backup`.
- The hook remembers the Python interpreter it was installed with, so it works even when your virtualenv is not activated.
- Emergency bypass (not recommended): `git push --no-verify`.

### Suppressing false positives

Inline, in any language:

```python
FAKE_TOKEN = "fixture-value-for-tests"  # preship: ignore
```

```js
const sample = "fixture-value-for-tests"; // preship: ignore
```

Whole files or folders go in a `.preshipignore` at the repo root, using gitignore-style syntax:

```gitignore
# Test fixtures with intentionally fake keys
tests/fixtures/
*.snap
/docs/examples/*.md
!tests/fixtures/must_scan.py
```

### GitHub Action

Add `.github/workflows/preship.yml` to any repository:

```yaml
name: PreShip Audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: KiritoTempest175/PreShip@main
        with:
          offline: "false"
          html: "false"
          tracked-only: "false"
          no-cache: "false"
```

All `with:` inputs are optional (`path` defaults to `.`, and the boolean flags default to `"false"`).

### Exit codes

| Command | 0 | 1 |
|---|---|---|
| `preship check` | No HIGH findings | At least one HIGH finding |
| `preship install-hook` | Hook installed | Not a git repository / error |
| `preship fix-readme` | README updated | Error |

## Demo

Catching a leaked secret before `git push` (with automatic masking) and verifying a clean run with an HTML report:

```text
$ preship check .
╭─────────────────────────── PreShip Summary ────────────────────────────╮
│ Repository:    /path/to/my-app                                         │
│ Repo License:  MIT                                                     │
│ Dependencies:  4 (4 PyPI, 0 npm)                                       │
│ Findings:      1 HIGH, 0 MEDIUM, 0 LOW (scanned in 0.14s)              │
╰────────────────────────────────────────────────────────────────────────╯
                                PreShip Findings
┏━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Category ┃ Rule           ┃ Location     ┃ Message                             ┃
┡━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH     │ secret   │ AWS_ACCESS_KEY │ src/app.py:4 │ AWS Access Key ID detected:         │
│          │          │                │              │ AKIA****MPLE. Deactivate the key... │
└──────────┴──────────┴────────────────┴──────────────┴─────────────────────────────────────┘
╭──────────────────────────────── PreShip ────────────────────────────────╮
│ FAIL 1 HIGH, 0 MEDIUM, 0 LOW                                            │
╰─────────────────────────────────────────────────────────────────────────╯

$ preship check . --html
╭─────────────────────────── PreShip Summary ────────────────────────────╮
│ Repository:    /path/to/my-app                                         │
│ Repo License:  MIT                                                     │
│ Dependencies:  4 (4 PyPI, 0 npm)                                       │
│ Findings:      0 HIGH, 0 MEDIUM, 0 LOW (scanned in 0.12s)              │
╰────────────────────────────────────────────────────────────────────────╯
╭──────────────────────────────── PreShip ────────────────────────────────╮
│ PASS No issues found.                                                   │
╰─────────────────────────────────────────────────────────────────────────╯
HTML report written to: /path/to/my-app/preship-report.html
```

The `--html` flag writes a standalone dark-mode HTML5 dashboard (`preship-report.html`) summarizing repository license status, severity-badged findings, and third-party dependency licenses for local inspection or demo review.

## Development

```bash
pip install -e ".[dev]"
pytest -v
preship check .     # Dogfooding: PreShip must pass on its own repo
```

The test fixtures build fake credentials at runtime from string fragments. The test files therefore never contain a secret verbatim, and `preship check .` stays clean without ignoring `tests/` wholesale.

## Team Contributions

| Member | Role | Contributions |
|---|---|---|
| **Muhammad Huzaifa Zaman** (`@KiritoTempest175`) | Security & Reporting | `models.py`, `scanner.py`, `rules.json`, `.preshipignore` & inline ignores, `hooks.py`, `html_report.py`, `tests/test_scanner.py`, `tests/test_hooks.py` |
| **Muhammad Ijlal Asif** (`@ijlal19-pk`) | Compliance, CLI & CI | `licenses.py`, `readme_gen.py`, `cli.py`, `action.yml`, `.github/workflows/preship.yml`, `tests/test_licenses.py`, `tests/test_readme_gen.py`, `tests/test_cli.py`, `tests/test_action.py` |

## Limitations

PreShip scans current file contents (or git-tracked files when `--tracked-only` is passed), not git commit history. A secret that was committed and later deleted from the working tree is not detected; diff- and history-aware scanning is on the roadmap.

## Roadmap

- Dependency parsers for Go (`go.mod`), Rust (`Cargo.toml`), and Java (Maven/Gradle)
- Scanning only the commits being pushed (diff-aware mode)
- IDE extensions (VS Code / JetBrains)

## License

PreShip is released under the [MIT License](LICENSE).

## Acknowledgements

PreShip is built on top of open-source Python tooling including **Typer** (CLI), **Rich** (terminal output), **httpx** (registry lookups), **tomli** (Python 3.10 TOML fallback), **setuptools** (packaging), **pytest** (testing), and **ruff** (linting).

<!-- PRESHIP:START -->
| Package | Ecosystem | License |
|---|---|---|
| typer | PyPI | MIT |
| rich | PyPI | MIT |
| httpx | PyPI | BSD-3-Clause |
| tomli | PyPI | MIT |
<!-- PRESHIP:END -->
