"""Shared, immutable data contracts used by every PreShip engine.

Every auditing engine (scanner, licenses, readme_gen) returns ``list[Finding]``
so the CLI, the HTML report, and the GitHub Action can treat results uniformly.
"""

from __future__ import annotations

from dataclasses import dataclass, field

#: Allowed severities, highest first. Any HIGH finding makes ``preship check`` exit 1.
SEVERITIES: tuple[str, ...] = ("HIGH", "MEDIUM", "LOW")
SEVERITY_RANK: dict[str, int] = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

#: Conventional categories. Not enforced, so new engines can add their own.
CATEGORY_SECRET = "secret"
CATEGORY_LICENSE = "license"
CATEGORY_README = "readme"


@dataclass(frozen=True)
class Finding:
    """A single issue detected by any PreShip engine."""

    file: str  # Repo-relative POSIX path, e.g. "src/config.py"
    line: int  # 1-based line number; 0 for file-level findings
    category: str  # "secret" | "license" | "readme"
    severity: str  # "HIGH" | "MEDIUM" | "LOW"
    rule_id: str  # e.g. "AWS_ACCESS_KEY", "HIGH_ENTROPY_SECRET"
    message: str  # Human-readable description + fix hint. NEVER the raw secret.

    def __post_init__(self) -> None:
        if "\\" in self.file:
            object.__setattr__(self, "file", self.file.replace("\\", "/"))
        if self.severity not in SEVERITY_RANK:
            raise ValueError(
                f"Invalid severity {self.severity!r}; expected one of {SEVERITIES}"
            )
        if self.line < 0:
            raise ValueError(f"line must be >= 0 (0 = file-level), got {self.line}")

    @property
    def is_blocking(self) -> bool:
        """True if this finding should abort ``git push``."""
        return self.severity == "HIGH"

    @property
    def location(self) -> str:
        """``file:line`` for line findings, just ``file`` for file-level ones."""
        return f"{self.file}:{self.line}" if self.line else self.file


@dataclass(frozen=True)
class Dependency:
    """A third-party package discovered in a manifest (used by licenses.py)."""

    name: str  # e.g. "typer"
    ecosystem: str  # "PyPI" | "npm"
    license: str = "Unknown"  # SPDX identifier or "Unknown"
    source: str = field(default="", compare=False)  # Manifest filename, e.g. "requirements.txt"


@dataclass
class AuditReport:
    """Aggregated result of a full ``preship check`` run."""

    repo_license: str | None = None
    findings: list[Finding] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    @property
    def has_blocking_findings(self) -> bool:
        return any(f.is_blocking for f in self.findings)

    @property
    def exit_code(self) -> int:
        return 1 if self.has_blocking_findings else 0
