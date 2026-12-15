"""Self-contained dark-mode HTML audit report exporter."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from pathlib import Path

from preship import __version__
from preship.models import SEVERITY_RANK, AuditReport

_CSS = """
:root {
  --bg: #0b0f19;
  --surface: #131a2a;
  --surface-alt: #1a2337;
  --border: #26324d;
  --text: #e6edf7;
  --muted: #93a4c3;
  --green: #22c55e;
  --green-bg: rgba(34, 197, 94, 0.14);
  --red: #ef4444;
  --red-bg: rgba(239, 68, 68, 0.15);
  --yellow: #f59e0b;
  --yellow-bg: rgba(245, 158, 11, 0.15);
  --cyan: #38bdf8;
  --cyan-bg: rgba(56, 189, 248, 0.15);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
  padding: 2rem 1.25rem 3.5rem;
}
.container { max-width: 1120px; margin: 0 auto; }
header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  padding-bottom: 1.25rem;
  border-bottom: 1px solid var(--border);
  margin-bottom: 1.5rem;
}
h1 { margin: 0; font-size: 1.6rem; letter-spacing: -0.02em; }
.meta { color: var(--muted); font-size: 0.88rem; margin-top: 0.25rem; }
.status-pill {
  padding: 0.45rem 1rem;
  border-radius: 999px;
  font-weight: 700;
  font-size: 0.88rem;
  letter-spacing: 0.04em;
  border: 1px solid transparent;
}
.status-pass { background: var(--green-bg); color: var(--green); border-color: rgba(34,197,94,0.35); }
.status-warn { background: var(--yellow-bg); color: var(--yellow); border-color: rgba(245,158,11,0.35); }
.status-fail { background: var(--red-bg); color: var(--red); border-color: rgba(239,68,68,0.35); }
.cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 0.9rem;
  margin-bottom: 1.75rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 1rem 1.15rem;
}
.card-label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }
.card-value { font-size: 1.45rem; font-weight: 700; margin-top: 0.3rem; }
.val-high { color: var(--red); }
.val-medium { color: var(--yellow); }
.val-low { color: var(--cyan); }
.val-ok { color: var(--green); }
section {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 1.25rem;
  margin-bottom: 1.5rem;
}
h2 { margin: 0 0 1rem; font-size: 1.1rem; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td {
  text-align: left;
  padding: 0.65rem 0.75rem;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  color: var(--muted);
  font-weight: 600;
  font-size: 0.78rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  background: var(--surface-alt);
}
tr:last-child td { border-bottom: none; }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.84rem;
  background: var(--surface-alt);
  padding: 0.15rem 0.4rem;
  border-radius: 5px;
}
.badge {
  display: inline-block;
  padding: 0.18rem 0.55rem;
  border-radius: 6px;
  font-size: 0.75rem;
  font-weight: 700;
  letter-spacing: 0.03em;
}
.badge-high { background: var(--red-bg); color: var(--red); }
.badge-medium { background: var(--yellow-bg); color: var(--yellow); }
.badge-low { background: var(--cyan-bg); color: var(--cyan); }
.empty {
  padding: 1rem;
  border-radius: 8px;
  background: var(--green-bg);
  color: var(--green);
  font-weight: 600;
}
.empty-muted {
  padding: 0.85rem;
  border-radius: 8px;
  background: var(--surface-alt);
  color: var(--muted);
}
footer { text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 2rem; }
"""


def render_html_report(
    report: AuditReport,
    output_path: str | Path,
    *,
    repo_path: str | Path | None = None,
    elapsed_seconds: float | None = None,
) -> Path:
    """Render ``report`` as a self-contained HTML5 document at ``output_path``."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    high_count = report.count("HIGH")
    med_count = report.count("MEDIUM")
    low_count = report.count("LOW")

    if high_count:
        status_cls, status_text = "status-fail", "FAIL — Push Blocked"
    elif med_count or low_count:
        status_cls, status_text = "status-warn", "PASS — With Warnings"
    else:
        status_cls, status_text = "status-pass", "PASS — Ready to Ship"

    lic_display = report.repo_license or "Missing"
    lic_cls = (
        "val-high"
        if not report.repo_license
        else ("val-medium" if report.repo_license == "UNKNOWN" else "val-ok")
    )

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    meta_parts = [f"PreShip v{escape(__version__)}", f"Generated {escape(timestamp)}"]
    if repo_path is not None:
        meta_parts.insert(0, f"Repo: {escape(str(repo_path))}")
    if elapsed_seconds is not None:
        meta_parts.append(f"{elapsed_seconds:.2f}s")

    sorted_findings = sorted(
        report.findings,
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id),
    )

    if sorted_findings:
        rows = []
        for f in sorted_findings:
            sev_lower = f.severity.lower()
            rows.append(
                "<tr>"
                f'<td><span class="badge badge-{escape(sev_lower)}">{escape(f.severity)}</span></td>'
                f"<td>{escape(f.category)}</td>"
                f"<td><code>{escape(f.rule_id)}</code></td>"
                f"<td><code>{escape(f.location)}</code></td>"
                f"<td>{escape(f.message)}</td>"
                "</tr>"
            )
        findings_html = (
            '<div class="table-wrap"><table>'
            "<thead><tr><th>Severity</th><th>Category</th><th>Rule</th><th>Location</th><th>Message</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody>"
            "</table></div>"
        )
    else:
        findings_html = (
            '<div class="empty">No issues found. Repository passed all secret, '
            "license, and README checks.</div>"
        )

    if report.dependencies:
        dep_rows = [
            "<tr>"
            f"<td><code>{escape(dep.name)}</code></td>"
            f"<td>{escape(dep.ecosystem)}</td>"
            f"<td>{escape(dep.license or 'Unknown')}</td>"
            "</tr>"
            for dep in report.dependencies
        ]
        deps_html = (
            '<div class="table-wrap"><table>'
            "<thead><tr><th>Package</th><th>Ecosystem</th><th>License</th></tr></thead>"
            f"<tbody>{''.join(dep_rows)}</tbody>"
            "</table></div>"
        )
    else:
        deps_html = '<div class="empty-muted">No third-party dependencies detected in manifests.</div>'

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>PreShip Audit Report</title>
  <style>{_CSS}</style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>PreShip Audit Report</h1>
        <div class="meta">{" &bull; ".join(meta_parts)}</div>
      </div>
      <div class="status-pill {status_cls}">{escape(status_text)}</div>
    </header>

    <div class="cards">
      <div class="card">
        <div class="card-label">Repo License</div>
        <div class="card-value {lic_cls}">{escape(lic_display)}</div>
      </div>
      <div class="card">
        <div class="card-label">Dependencies Scanned</div>
        <div class="card-value">{len(report.dependencies)}</div>
      </div>
      <div class="card">
        <div class="card-label">High Severity</div>
        <div class="card-value {'val-high' if high_count else 'val-ok'}">{high_count}</div>
      </div>
      <div class="card">
        <div class="card-label">Medium Severity</div>
        <div class="card-value {'val-medium' if med_count else ''}">{med_count}</div>
      </div>
      <div class="card">
        <div class="card-label">Low Severity</div>
        <div class="card-value {'val-low' if low_count else ''}">{low_count}</div>
      </div>
    </div>

    <section>
      <h2>Findings ({len(report.findings)})</h2>
      {findings_html}
    </section>

    <section>
      <h2>Third-Party Dependencies ({len(report.dependencies)})</h2>
      {deps_html}
    </section>

    <footer>Generated locally by PreShip &mdash; 100% offline-safe secret &amp; compliance auditing.</footer>
  </div>
</body>
</html>
"""
    target.write_text(doc, encoding="utf-8", newline="\n")
    return target
