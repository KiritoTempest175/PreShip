"""PreShip command-line interface."""

from __future__ import annotations

import contextlib
import json
import os
import sys
import time
import webbrowser
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from preship import __version__
from preship.hooks import (
    HookInstallError,
    get_hooks_path_override,
    hook_path,
    install_pre_push_hook,
    is_preship_hook,
)
from preship.html_report import render_html_report
from preship.licenses import (
    check_conflicts,
    detect_repo_license,
    fetch_license_info,
    parse_node_deps,
    parse_python_deps,
)
from preship.models import SEVERITY_RANK, AuditReport, Dependency, Finding
from preship.readme_gen import audit_readme, update_acknowledgements
from preship.scanner import scan_repository

app = typer.Typer(
    name="preship",
    help="PreShip: catch leaked secrets, license conflicts, and README gaps before you push.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console(highlight=False)

SEVERITY_STYLES = {"HIGH": "bold red", "MEDIUM": "yellow", "LOW": "cyan"}

_PATH_ARG = typer.Argument(
    Path("."),
    help="Repository root to operate on.",
    exists=True,
    file_okay=False,
    dir_okay=True,
    resolve_path=True,
)


def _safe_streams() -> None:
    """Never crash on consoles/pipes that can't encode some character (e.g. cp1252 in Git hooks)."""
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError):
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"preship {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show the version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """PreShip: a pre-push safety net for secrets, licenses, and README attribution."""
    _safe_streams()


def _collect_dependencies(root: Path, *, offline: bool, use_cache: bool = True) -> list[Dependency]:
    """Parse Python and Node.js manifests and resolve package licenses."""
    raw_deps = parse_python_deps(root) + parse_node_deps(root)
    return fetch_license_info(raw_deps, offline=offline, use_cache=use_cache)


def run_full_audit(
    root: Path,
    *,
    offline: bool = False,
    use_cache: bool = True,
    tracked_only: bool = False,
) -> AuditReport:
    """Execute secret, license, dependency, and README audits on ``root``."""
    secret_findings = scan_repository(root, tracked_only=tracked_only)
    repo_license, license_findings = detect_repo_license(root)
    dependencies = _collect_dependencies(root, offline=offline, use_cache=use_cache)
    conflict_findings = check_conflicts(repo_license, dependencies)
    readme_findings = audit_readme(root)

    all_findings: list[Finding] = [
        *secret_findings,
        *license_findings,
        *conflict_findings,
        *readme_findings,
    ]
    return AuditReport(
        repo_license=repo_license,
        findings=all_findings,
        dependencies=dependencies,
    )


def _is_interactive_terminal() -> bool:
    """True when running directly in an interactive terminal (not CI, tests, or git hooks)."""
    if any(os.environ.get(var) for var in ("CI", "PYTEST_CURRENT_TEST", "GIT_EXEC_PATH")):
        return False
    return bool(sys.stdout.isatty())


def _open_html_report(report_path: Path) -> bool:
    """Open the generated HTML report in the user's default browser."""
    try:
        return bool(webbrowser.open(report_path.resolve().as_uri()))
    except (OSError, webbrowser.Error):
        return False


def _format_license_badge(repo_license: str | None) -> str:
    if repo_license is None:
        return "[bold red]Missing[/]"
    if repo_license == "UNKNOWN":
        return "[yellow]UNKNOWN[/]"
    return f"[bold green]{escape(repo_license)}[/]"


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id),
    )


def build_json_payload(
    report: AuditReport,
    root: Path,
    elapsed: float,
    *,
    html_report: Path | None = None,
) -> dict[str, object]:
    """Serialize an ``AuditReport`` into a machine-readable JSON dictionary."""
    sorted_findings = _sort_findings(report.findings)
    payload: dict[str, object] = {
        "repository": str(root),
        "repo_license": report.repo_license,
        "exit_code": report.exit_code,
        "elapsed_seconds": round(elapsed, 4),
        "summary": {
            "high": report.count("HIGH"),
            "medium": report.count("MEDIUM"),
            "low": report.count("LOW"),
            "total": len(report.findings),
        },
        "findings": [
            {
                "file": f.file,
                "line": f.line,
                "location": f.location,
                "category": f.category,
                "severity": f.severity,
                "rule_id": f.rule_id,
                "message": f.message,
            }
            for f in sorted_findings
        ],
        "dependencies": [
            {
                "name": d.name,
                "ecosystem": d.ecosystem,
                "license": d.license,
                "source": d.source,
            }
            for d in report.dependencies
        ],
    }
    if html_report is not None:
        payload["html_report"] = str(html_report.resolve())
    return payload


def render_report(report: AuditReport, root: Path, elapsed: float) -> None:
    """Render a Rich summary header, findings table (if any), and status panel."""
    high = report.count("HIGH")
    medium = report.count("MEDIUM")
    low = report.count("LOW")

    pypi_count = sum(1 for d in report.dependencies if d.ecosystem == "PyPI")
    npm_count = sum(1 for d in report.dependencies if d.ecosystem == "npm")
    dep_summary = (
        f"{len(report.dependencies)} ({pypi_count} PyPI, {npm_count} npm)"
        if report.dependencies
        else "0"
    )

    header = Table.grid(padding=(0, 2))
    header.add_column(style="bold")
    header.add_column()
    header.add_row("Repository:", escape(str(root)))
    header.add_row("Repo License:", _format_license_badge(report.repo_license))
    header.add_row("Dependencies:", escape(dep_summary))
    header.add_row(
        "Findings:",
        f"[bold red]{high} HIGH[/], [yellow]{medium} MEDIUM[/], [cyan]{low} LOW[/] "
        f"[dim](scanned in {elapsed:.2f}s)[/]",
    )
    console.print(Panel(header, title="PreShip Summary", border_style="blue"))

    if not report.findings:
        console.print(
            Panel(
                f"[bold green]PASS[/] No issues found.\nScanned {escape(str(root))} in {elapsed:.2f}s",
                border_style="green",
                title="PreShip",
            )
        )
        return

    table = Table(title="PreShip Findings", show_lines=True, expand=False)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Category", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Location", overflow="fold")
    table.add_column("Message", overflow="fold")

    sorted_findings = _sort_findings(report.findings)
    for finding in sorted_findings:
        table.add_row(
            Text(finding.severity, style=SEVERITY_STYLES.get(finding.severity, "")),
            Text(finding.category),
            Text(finding.rule_id),
            Text(finding.location),
            Text(finding.message),
        )
    console.print(table)

    tally = f"{high} HIGH, {medium} MEDIUM, {low} LOW"
    if high:
        console.print(
            Panel(
                f"[bold red]FAIL[/] {tally}\nScanned {escape(str(root))} in {elapsed:.2f}s",
                border_style="red",
                title="PreShip",
            )
        )
    else:
        console.print(
            Panel(
                f"[bold yellow]PASS (with warnings)[/] {tally}\nScanned {escape(str(root))} in {elapsed:.2f}s",
                border_style="yellow",
                title="PreShip",
            )
        )


@app.command()
def check(
    path: Path = _PATH_ARG,
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Skip live PyPI/npm registry lookups and use local metadata only.",
    ),
    html: bool | None = typer.Option(
        None,
        "--html/--no-html",
        help=(
            "Write a self-contained HTML audit report to <PATH>/preship-report.html "
            "(auto-enabled in interactive terminals)."
        ),
    ),
    html_out: Path | None = typer.Option(
        None,
        "--html-out",
        help="Write the HTML audit report to a custom path instead of <PATH>/preship-report.html.",
    ),
    open_browser: bool | None = typer.Option(
        None,
        "--open/--no-open",
        help="Open the HTML audit report in the default browser (auto-enabled in interactive terminals).",
    ),
    no_cache: bool = typer.Option(
        False,
        "--no-cache",
        help="Bypass the on-disk license lookup cache.",
    ),
    tracked_only: bool = typer.Option(
        False,
        "--tracked-only",
        help="Only scan git-tracked files (falls back to full walk outside a git repo).",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Emit audit results as machine-readable JSON instead of terminal tables.",
    ),
) -> None:
    """Audit secrets, licenses, dependencies, and README. Exits 1 on HIGH findings."""
    started = time.perf_counter()
    report = run_full_audit(path, offline=offline, use_cache=not no_cache, tracked_only=tracked_only)
    elapsed = time.perf_counter() - started

    interactive = _is_interactive_terminal()
    auto_html = interactive and not json_output
    if html is False:
        report_dest = None
    elif html_out is not None:
        report_dest = html_out
    elif html is True or open_browser is True or auto_html:
        report_dest = path / "preship-report.html"
    else:
        report_dest = None

    written = (
        render_html_report(report, report_dest, repo_path=path, elapsed_seconds=elapsed)
        if report_dest is not None
        else None
    )
    should_open = written is not None and (open_browser is True or (open_browser is None and auto_html))
    opened = _open_html_report(written) if should_open else False

    if json_output:
        payload = build_json_payload(report, path, elapsed, html_report=written)
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        render_report(report, path, elapsed)
        if written is not None:
            console.print(
                f"[bold green]HTML report written to:[/] {escape(str(written.resolve()))}",
                soft_wrap=True,
            )
            if opened:
                console.print("[dim]Opened HTML report in your default browser.[/]")

    raise typer.Exit(code=report.exit_code)


@app.command("fix-readme")
def fix_readme(
    path: Path = _PATH_ARG,
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Skip live PyPI/npm registry lookups and use local metadata only.",
    ),
    no_cache: bool = typer.Option(
        False,
        "--no-cache",
        help="Bypass the on-disk license lookup cache.",
    ),
) -> None:
    """Generate or update the third-party acknowledgements table in README.md."""
    deps = _collect_dependencies(path, offline=offline, use_cache=not no_cache)
    updated = update_acknowledgements(path, deps)
    if not updated:
        console.print(
            Panel(
                f"[bold red]Error:[/] README.md not found in {escape(str(path))}. "
                "Create a README.md file first.",
                border_style="red",
                title="PreShip",
            )
        )
        raise typer.Exit(code=1)

    console.print(
        Panel(
            f"[bold green]Updated[/] third-party acknowledgements in "
            f"{escape(str(path / 'README.md'))} ({len(deps)} dependencies).",
            border_style="green",
            title="PreShip",
        )
    )


@app.command("install-hook")
def install_hook(path: Path = _PATH_ARG) -> None:
    """Install a git pre-push hook that runs `preship check` before every push."""
    try:
        existing = hook_path(path)
        will_backup = existing.exists() and not is_preship_hook(existing)
        installed = install_pre_push_hook(path)
    except HookInstallError as exc:
        console.print(f"[bold red]Error:[/] {escape(str(exc))}")
        raise typer.Exit(code=1) from exc

    lines = [f"[bold green]Installed[/] pre-push hook at {escape(str(installed))}"]
    if will_backup:
        lines.append("Your previous pre-push hook was saved as pre-push.backup.")
    lines.append("Every `git push` will now run `preship check` and is blocked on HIGH findings.")
    console.print(Panel("\n".join(lines), border_style="green", title="PreShip"))

    override = get_hooks_path_override(path)
    if override:
        console.print(
            f"[yellow]Warning:[/] git is configured with core.hooksPath={escape(override)}, "
            "so .git/hooks is ignored. Add `preship check` to that hooks directory instead."
        )


COMMAND_GUIDE: tuple[tuple[str, str], ...] = (
    (
        "preship check",
        "Audit current repo; exits 1 on HIGH findings",
    ),
    (
        "preship check path/to/repo --offline",
        "Audit using local metadata + cache only (no network)",
    ),
    (
        "preship check --tracked-only",
        "Scan only git-tracked files (skips untracked scratch files)",
    ),
    (
        "preship check --no-cache",
        "Bypass the 7-day on-disk license cache",
    ),
    (
        "preship check --html",
        "Export preship-report.html in target dir",
    ),
    (
        "preship check --html-out custom.html",
        "Override the HTML report destination",
    ),
    (
        "preship check --open / --no-open",
        "Force-open or skip auto-opening HTML in browser",
    ),
    (
        "preship check --no-html",
        "Skip generating preship-report.html",
    ),
    (
        "preship check --json",
        "Emit machine-readable JSON for CI/tooling",
    ),
    (
        "preship install-hook",
        "Block `git push` when HIGH findings exist",
    ),
    (
        "preship fix-readme",
        "Generate/update the README acknowledgements table",
    ),
    (
        "preship fix-readme --offline --no-cache",
        "Update README without network or license cache",
    ),
    (
        "preship help",
        "Show all commands with one-line descriptions",
    ),
    (
        "preship --version",
        "Show the installed PreShip version",
    ),
)


@app.command("help")
def show_help() -> None:
    """Show all PreShip commands in sequence with a one-line description of each."""
    table = Table(title="PreShip Command Guide", show_lines=True, expand=False)
    table.add_column("Command", style="bold cyan", overflow="fold")
    table.add_column("Description", overflow="fold")
    for command, description in COMMAND_GUIDE:
        table.add_row(command, description)
    console.print(table)
    console.print("[dim]Tip: Run 'preship <command> --help' for detailed options on any command.[/]")


if __name__ == "__main__":  # Enables `python -m preship.cli`, which the git hook uses.
    app()
