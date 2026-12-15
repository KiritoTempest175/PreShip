"""PreShip command-line interface."""

from __future__ import annotations

import contextlib
import sys
import time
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


def _format_license_badge(repo_license: str | None) -> str:
    if repo_license is None:
        return "[bold red]Missing[/]"
    if repo_license == "UNKNOWN":
        return "[yellow]UNKNOWN[/]"
    return f"[bold green]{escape(repo_license)}[/]"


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

    sorted_findings = sorted(
        report.findings,
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id),
    )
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
    html: bool = typer.Option(
        False,
        "--html",
        help="Write a self-contained HTML audit report to <PATH>/preship-report.html.",
    ),
    html_out: Path | None = typer.Option(
        None,
        "--html-out",
        help="Write the HTML audit report to a custom path instead of <PATH>/preship-report.html.",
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
) -> None:
    """Audit secrets, licenses, dependencies, and README. Exits 1 on HIGH findings."""
    started = time.perf_counter()
    report = run_full_audit(path, offline=offline, use_cache=not no_cache, tracked_only=tracked_only)
    elapsed = time.perf_counter() - started

    render_report(report, path, elapsed)

    report_dest = html_out if html_out is not None else (path / "preship-report.html" if html else None)
    if report_dest is not None:
        written = render_html_report(report, report_dest, repo_path=path, elapsed_seconds=elapsed)
        console.print(
            f"[bold green]HTML report written to:[/] {escape(str(written.resolve()))}",
            soft_wrap=True,
        )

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


if __name__ == "__main__":  # Enables `python -m preship.cli`, which the git hook uses.
    app()
