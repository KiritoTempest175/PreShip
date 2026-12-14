"""License & dependency compliance auditor (Member B).

Public API
----------
- ``detect_repo_license(root_path)`` -> ``tuple[str | None, list[Finding]]``
- ``parse_python_deps(root_path)`` -> ``list[Dependency]``
- ``parse_node_deps(root_path)`` -> ``list[Dependency]``
- ``fetch_license_info(deps, offline=False)`` -> ``list[Dependency]``
- ``check_conflicts(repo_license, deps)`` -> ``list[Finding]``
"""

from __future__ import annotations

import importlib.metadata
import json
import re
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    import tomli as tomllib  # type: ignore[no-redef]

from preship.models import CATEGORY_LICENSE, Dependency, Finding

LICENSE_CANDIDATES: tuple[str, ...] = (
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "COPYING",
    "COPYING.md",
    "COPYING.txt",
    "LICENCE",
    "LICENCE.md",
    "LICENCE.txt",
)

PERMISSIVE_LICENSES: frozenset[str] = frozenset(
    {"MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Apache-2.0"}
)
STRONG_COPYLEFT_LICENSES: frozenset[str] = frozenset(
    {"GPL-2.0", "GPL-3.0", "AGPL-3.0"}
)

HTTP_TIMEOUT_SECONDS = 5.0
MAX_CONCURRENT_REQUESTS = 8

# PEP 508 package name at the start of a requirement specifier
_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._\-]*[A-Za-z0-9])?)")
_SPDX_HEADER_RE = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-+]+)", re.IGNORECASE)

# Direct alias map for short license strings from PyPI, npm, and wheel metadata
_LICENSE_ALIASES: dict[str, str] = {
    "mit": "MIT",
    "mit license": "MIT",
    "the mit license": "MIT",
    "the mit license (mit)": "MIT",
    "expat": "MIT",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "asl 2": "Apache-2.0",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "3-clause bsd": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "modified bsd": "BSD-3-Clause",
    "bsd": "BSD-3-Clause",
    "bsd license": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 2-clause license": "BSD-2-Clause",
    "2-clause bsd": "BSD-2-Clause",
    "simplified bsd": "BSD-2-Clause",
    "isc": "ISC",
    "isc license": "ISC",
    "isc license (iscl)": "ISC",
    "mpl-2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "gpl-3.0": "GPL-3.0",
    "gpl-3.0-only": "GPL-3.0",
    "gpl-3.0-or-later": "GPL-3.0",
    "gpl-3.0+": "GPL-3.0",
    "gplv3": "GPL-3.0",
    "gplv3+": "GPL-3.0",
    "gpl 3": "GPL-3.0",
    "gpl-3": "GPL-3.0",
    "gnu general public license v3": "GPL-3.0",
    "gnu general public license v3 (gplv3)": "GPL-3.0",
    "gpl-2.0": "GPL-2.0",
    "gpl-2.0-only": "GPL-2.0",
    "gpl-2.0-or-later": "GPL-2.0",
    "gpl-2.0+": "GPL-2.0",
    "gplv2": "GPL-2.0",
    "gplv2+": "GPL-2.0",
    "gpl 2": "GPL-2.0",
    "gpl-2": "GPL-2.0",
    "gnu general public license v2": "GPL-2.0",
    "gnu general public license v2 (gplv2)": "GPL-2.0",
    "lgpl-3.0": "LGPL-3.0",
    "lgpl-3.0-only": "LGPL-3.0",
    "lgpl-3.0-or-later": "LGPL-3.0",
    "lgplv3": "LGPL-3.0",
    "lgpl-2.1": "LGPL-2.1",
    "lgpl-2.1-only": "LGPL-2.1",
    "lgpl-2.1-or-later": "LGPL-2.1",
    "agpl-3.0": "AGPL-3.0",
    "agpl-3.0-only": "AGPL-3.0",
    "agpl-3.0-or-later": "AGPL-3.0",
    "agplv3": "AGPL-3.0",
    "gnu affero general public license v3": "AGPL-3.0",
    "psf-2.0": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
    "unlicense": "Unlicense",
    "the unlicense": "Unlicense",
    "0bsd": "0BSD",
    "cc0-1.0": "CC0-1.0",
}


def _normalize_py_name(name: str) -> str:
    """PEP 503 normalized package name."""
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def identify_license_text(text: str) -> str:
    """Identify a license SPDX ID from full license text or header."""
    if not text or not text.strip():
        return "UNKNOWN"

    spdx_match = _SPDX_HEADER_RE.search(text)
    if spdx_match:
        token = spdx_match.group(1).strip()
        mapped = _LICENSE_ALIASES.get(token.lower())
        if mapped:
            return mapped

    short = " ".join(text.strip().split())
    if len(short) <= 80 and short.lower() in _LICENSE_ALIASES:
        return _LICENSE_ALIASES[short.lower()]

    normalized = " ".join(text.lower().split())

    # Check GNU family from most specific (Affero / Lesser) to General Public License
    if "gnu affero general public license" in normalized:
        if "version 3" in normalized:
            return "AGPL-3.0"
    if "gnu lesser general public license" in normalized or "gnu library general public license" in normalized:
        if "version 3" in normalized:
            return "LGPL-3.0"
    if "gnu general public license" in normalized:
        # Avoid matching mere mentions of GPL compatibility inside other licenses unless GPL header is present
        header = normalized[:400]
        if "gnu general public license" in header:
            if "version 3" in header:
                return "GPL-3.0"
            if "version 2" in header:
                return "GPL-2.0"

    if "apache license" in normalized and ("version 2.0" in normalized or "apache.org/licenses/license-2.0" in normalized):
        return "Apache-2.0"

    if "mozilla public license" in normalized and ("version 2.0" in normalized or "2.0" in normalized[:200]):
        return "MPL-2.0"

    if (
        "permission is hereby granted, free of charge, to any person obtaining a copy" in normalized
        or normalized.startswith("mit license")
        or "the mit license" in normalized[:200]
    ):
        return "MIT"

    if (
        "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee"
        in normalized
        or normalized.startswith("isc license")
    ):
        return "ISC"

    if "redistribution and use in source and binary forms, with or without modification" in normalized:
        if (
            "neither the name" in normalized
            or "endorse or promote products derived from this software" in normalized
            or "bsd 3-clause" in normalized[:200]
            or "bsd-3-clause" in normalized[:200]
        ):
            return "BSD-3-Clause"
        return "BSD-2-Clause"

    if "bsd 3-clause" in normalized[:200] or "bsd-3-clause" in normalized[:200]:
        return "BSD-3-Clause"
    if "bsd 2-clause" in normalized[:200] or "bsd-2-clause" in normalized[:200]:
        return "BSD-2-Clause"

    return "UNKNOWN"


def _find_license_file(root: Path) -> Path | None:
    """Locate the repository license file in ``root``."""
    for name in LICENSE_CANDIDATES:
        candidate = root / name
        if candidate.is_file():
            return candidate
    # Case-insensitive fallback for case-sensitive filesystems
    lower_targets = {c.lower(): i for i, c in enumerate(LICENSE_CANDIDATES)}
    matches: list[tuple[int, Path]] = []
    try:
        for entry in root.iterdir():
            if entry.is_file() and entry.name.lower() in lower_targets:
                matches.append((lower_targets[entry.name.lower()], entry))
    except OSError:
        return None
    if matches:
        matches.sort(key=lambda item: item[0])
        return matches[0][1]
    return None


def detect_repo_license(root_path: str | Path) -> tuple[str | None, list[Finding]]:
    """Detect the repository's open-source license and return ``(spdx_or_none, findings)``."""
    root = Path(root_path)
    license_file = _find_license_file(root)
    if license_file is None:
        return (
            None,
            [
                Finding(
                    file="LICENSE",
                    line=0,
                    category=CATEGORY_LICENSE,
                    severity="HIGH",
                    rule_id="MISSING_LICENSE",
                    message=(
                        "No LICENSE file found (checked LICENSE, LICENSE.md, LICENSE.txt, COPYING). "
                        "Add a recognized open-source license such as MIT or Apache-2.0."
                    ),
                )
            ],
        )

    text = license_file.read_text(encoding="utf-8", errors="replace")
    detected = identify_license_text(text)
    if detected == "UNKNOWN":
        return (
            "UNKNOWN",
            [
                Finding(
                    file=license_file.name,
                    line=0,
                    category=CATEGORY_LICENSE,
                    severity="MEDIUM",
                    rule_id="UNRECOGNIZED_LICENSE",
                    message=(
                        f"Could not identify a standard SPDX license in '{license_file.name}'. "
                        "Use standard license text (e.g., MIT, Apache-2.0, BSD-3-Clause, GPL-3.0)."
                    ),
                )
            ],
        )
    return detected, []


# --------------------------------------------------------------------------- manifest parsing


def _extract_pep508_name(spec: str) -> str | None:
    """Extract package name from a PEP 508 / pip requirement string."""
    cleaned = spec.split("#", 1)[0].strip()
    if not cleaned or cleaned.startswith("-"):
        return None
    # Skip bare URLs or filesystem paths that have no package name before '@'
    if "://" in cleaned and "@" not in cleaned:
        return None
    if cleaned.startswith((".", "/", "\\")):
        return None
    cleaned = cleaned.split(";", 1)[0].strip()
    if "@" in cleaned:
        cleaned = cleaned.split("@", 1)[0].strip()
    cleaned = cleaned.split("[", 1)[0].strip()
    match = _PEP508_NAME_RE.match(cleaned)
    return match.group(1) if match else None


def _iter_requirements_lines(text: str) -> Iterable[str]:
    """Yield logical lines from requirements.txt, joining trailing ``\\`` continuations."""
    buf = ""
    for raw_line in text.splitlines():
        # Strip full-line comments early before handling continuations
        stripped = raw_line.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if raw_line.rstrip().endswith("\\"):
            buf += raw_line.rstrip()[:-1] + " "
            continue
        yield buf + raw_line
        buf = ""
    if buf.strip():
        yield buf


def parse_python_deps(root_path: str | Path) -> list[Dependency]:
    """Parse Python dependencies from ``pyproject.toml`` and ``requirements.txt``."""
    root = Path(root_path)
    seen: set[str] = set()
    deps: list[Dependency] = []

    def add(pkg_name: str | None) -> None:
        if not pkg_name:
            return
        norm = _normalize_py_name(pkg_name)
        if norm and norm not in seen:
            seen.add(norm)
            deps.append(Dependency(name=pkg_name, ecosystem="PyPI", license="Unknown"))

    pyproject_path = root / "pyproject.toml"
    if pyproject_path.is_file():
        try:
            data = tomllib.loads(pyproject_path.read_text(encoding="utf-8", errors="replace"))
        except (tomllib.TOMLDecodeError, OSError):
            data = {}
        project_deps = data.get("project", {}).get("dependencies", [])
        if isinstance(project_deps, list):
            for entry in project_deps:
                if isinstance(entry, str):
                    add(_extract_pep508_name(entry))
        poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        if isinstance(poetry_deps, dict):
            for pkg in poetry_deps:
                if isinstance(pkg, str) and pkg.lower() != "python":
                    add(pkg)

    req_path = root / "requirements.txt"
    if req_path.is_file():
        try:
            req_text = req_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            req_text = ""
        for line in _iter_requirements_lines(req_text):
            add(_extract_pep508_name(line))

    return deps


def parse_node_deps(root_path: str | Path) -> list[Dependency]:
    """Parse Node.js ``dependencies`` and ``devDependencies`` from ``package.json``."""
    pkg_json = Path(root_path) / "package.json"
    if not pkg_json.is_file():
        return []
    try:
        data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []
    if not isinstance(data, dict):
        return []

    seen: set[str] = set()
    deps: list[Dependency] = []
    for section in ("dependencies", "devDependencies"):
        mapping = data.get(section)
        if not isinstance(mapping, dict):
            continue
        for name in mapping:
            if isinstance(name, str) and name.strip() and name not in seen:
                seen.add(name)
                deps.append(Dependency(name=name.strip(), ecosystem="npm", license="Unknown"))
    return deps


# --------------------------------------------------------------------------- license resolution


def _classifier_to_spdx(classifiers: Sequence[str]) -> str:
    """Extract an SPDX identifier from Trove ``License :: ...`` classifiers."""
    for clf in classifiers:
        if not isinstance(clf, str) or not clf.startswith("License ::"):
            continue
        leaf = clf.rsplit("::", 1)[-1].strip()
        low = leaf.lower()
        if low in _LICENSE_ALIASES:
            return _LICENSE_ALIASES[low]
        if "affero" in low and ("v3" in low or "3" in low):
            return "AGPL-3.0"
        if "lesser" in low or "lgpl" in low:
            if "v3" in low or "3" in low:
                return "LGPL-3.0"
            if "2.1" in low:
                return "LGPL-2.1"
        if "gnu general public license" in low or "gpl" in low:
            if "v3" in low or "3" in low:
                return "GPL-3.0"
            if "v2" in low or "2" in low:
                return "GPL-2.0"
        if "apache" in low:
            return "Apache-2.0"
        if "mit" in low:
            return "MIT"
        if "bsd" in low:
            return "BSD-2-Clause" if "2" in low else "BSD-3-Clause"
        if "isc" in low:
            return "ISC"
        if "mozilla" in low or "mpl" in low:
            return "MPL-2.0"
        if "python software foundation" in low:
            return "PSF-2.0"
    return "Unknown"


def normalize_license_value(raw: str | None, classifiers: Sequence[str] = ()) -> str:
    """Normalize raw registry/wheel license metadata into a clean SPDX identifier."""
    if raw and isinstance(raw, str):
        cleaned = raw.strip()
        if cleaned and cleaned.lower() not in {"unknown", "none", "null", "other/proprietary"}:
            # Single-line SPDX expression or common alias
            if "\n" not in cleaned and len(cleaned) <= 100:
                alias = _LICENSE_ALIASES.get(cleaned.lower())
                if alias:
                    return alias
                # Normalize compound expressions like "MIT OR Apache-2.0"
                if " OR " in cleaned or " AND " in cleaned:
                    return cleaned.strip("()")
                # Accept clean SPDX-looking tokens (e.g. "BSD-3-Clause", "PSF-2.0")
                if re.fullmatch(r"[A-Za-z0-9.\-+]+", cleaned):
                    return _LICENSE_ALIASES.get(cleaned.lower(), cleaned)
            # Multi-line or long text: run full-text detector
            detected = identify_license_text(cleaned)
            if detected != "UNKNOWN":
                return detected

    from_clf = _classifier_to_spdx(classifiers)
    if from_clf != "Unknown":
        return from_clf

    return "Unknown"


def _resolve_local_python_license(pkg_name: str) -> str:
    """Inspect local ``importlib.metadata`` for an installed Python distribution."""
    candidates = [pkg_name, _normalize_py_name(pkg_name), pkg_name.replace("-", "_")]
    seen: set[str] = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        try:
            meta = importlib.metadata.metadata(candidate)
        except importlib.metadata.PackageNotFoundError:
            continue
        classifiers = meta.get_all("Classifier") or []
        for field in ("License-Expression", "License"):
            resolved = normalize_license_value(meta.get(field), classifiers=classifiers)
            if resolved != "Unknown":
                return resolved
        from_clf = _classifier_to_spdx(classifiers)
        if from_clf != "Unknown":
            return from_clf
    return "Unknown"


def _extract_npm_license(payload: dict) -> str:
    """Extract normalized license from npm registry JSON."""
    raw = payload.get("license")
    if isinstance(raw, str):
        return normalize_license_value(raw)
    if isinstance(raw, dict) and isinstance(raw.get("type"), str):
        return normalize_license_value(raw["type"])
    licenses_list = payload.get("licenses")
    if isinstance(licenses_list, list):
        parts: list[str] = []
        for item in licenses_list:
            if isinstance(item, str):
                norm = normalize_license_value(item)
            elif isinstance(item, dict) and isinstance(item.get("type"), str):
                norm = normalize_license_value(item["type"])
            else:
                norm = "Unknown"
            if norm != "Unknown" and norm not in parts:
                parts.append(norm)
        if parts:
            return " OR ".join(parts)
    return "Unknown"


def _fetch_remote_one(dep: Dependency, client: httpx.Client) -> str:
    """Query PyPI or npm registry for a single dependency's license."""
    try:
        if dep.ecosystem == "PyPI":
            url = f"https://pypi.org/pypi/{_normalize_py_name(dep.name)}/json"
            resp = client.get(url)
            if resp.status_code != 200:
                return "Unknown"
            info = resp.json().get("info") or {}
            if not isinstance(info, dict):
                return "Unknown"
            classifiers = info.get("classifiers") if isinstance(info.get("classifiers"), list) else []
            for key in ("license_expression", "license"):
                resolved = normalize_license_value(info.get(key), classifiers=classifiers)
                if resolved != "Unknown":
                    return resolved
            return _classifier_to_spdx(classifiers)

        if dep.ecosystem == "npm":
            url = f"https://registry.npmjs.org/{dep.name}/latest"
            resp = client.get(url)
            if resp.status_code != 200:
                return "Unknown"
            data = resp.json()
            return _extract_npm_license(data) if isinstance(data, dict) else "Unknown"
    except (httpx.HTTPError, ValueError, KeyError, TypeError, OSError):
        return "Unknown"
    return "Unknown"


def fetch_license_info(deps: Iterable[Dependency], offline: bool = False) -> list[Dependency]:
    """Resolve licenses for ``deps`` via local metadata first, then PyPI/npm registries."""
    dep_list = list(deps)
    if not dep_list:
        return []

    resolved_licenses: list[str] = []
    unresolved_indices: list[int] = []

    for idx, dep in enumerate(dep_list):
        existing = normalize_license_value(dep.license) if dep.license and dep.license != "Unknown" else "Unknown"
        if existing != "Unknown":
            resolved_licenses.append(existing)
            continue

        local_lic = _resolve_local_python_license(dep.name) if dep.ecosystem == "PyPI" else "Unknown"
        resolved_licenses.append(local_lic)
        if local_lic == "Unknown":
            unresolved_indices.append(idx)

    if unresolved_indices and not offline:
        max_workers = min(MAX_CONCURRENT_REQUESTS, len(unresolved_indices))
        try:
            with httpx.Client(timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=True) as client:
                with ThreadPoolExecutor(max_workers=max_workers) as pool:
                    futures = {
                        idx: pool.submit(_fetch_remote_one, dep_list[idx], client)
                        for idx in unresolved_indices
                    }
                    for idx, fut in futures.items():
                        try:
                            resolved_licenses[idx] = fut.result()
                        except Exception:  # pragma: no cover - defensive safety net
                            resolved_licenses[idx] = "Unknown"
        except Exception:  # pragma: no cover - never crash on transport init failure
            pass

    return [
        Dependency(name=dep.name, ecosystem=dep.ecosystem, license=resolved_licenses[i])
        for i, dep in enumerate(dep_list)
    ]


# --------------------------------------------------------------------------- conflict matrix


def _is_strong_copyleft(spdx: str) -> bool:
    """True if ``spdx`` requires strong copyleft obligations (not satisfied by an OR alternative)."""
    normalized = normalize_license_value(spdx)
    if normalized in STRONG_COPYLEFT_LICENSES:
        return True
    # Dual-licensed expressions like "MIT OR GPL-3.0" allow choosing the permissive option
    if " OR " in spdx:
        options = [opt.strip(" ()") for opt in spdx.split(" OR ")]
        return all(_is_strong_copyleft(opt) for opt in options if opt)
    if " AND " in spdx:
        parts = [part.strip(" ()") for part in spdx.split(" AND ")]
        return any(_is_strong_copyleft(part) for part in parts if part)
    upper = spdx.strip().upper()
    return upper.startswith(("GPL-2", "GPL-3", "AGPL-3"))


def _manifest_for_ecosystem(ecosystem: str) -> str:
    return "package.json" if ecosystem == "npm" else "pyproject.toml"


def check_conflicts(repo_license: str | None, deps: Iterable[Dependency]) -> list[Finding]:
    """Compare dependency licenses against ``repo_license`` and return findings."""
    findings: list[Finding] = []
    canonical_repo = normalize_license_value(repo_license) if repo_license else None
    repo_is_permissive = canonical_repo in PERMISSIVE_LICENSES

    for dep in deps:
        dep_lic = (dep.license or "").strip()
        manifest = _manifest_for_ecosystem(dep.ecosystem)

        if not dep_lic or dep_lic.lower() == "unknown":
            findings.append(
                Finding(
                    file=manifest,
                    line=0,
                    category=CATEGORY_LICENSE,
                    severity="LOW",
                    rule_id="UNKNOWN_DEP_LICENSE",
                    message=(
                        f"Could not determine license for dependency '{dep.name}' ({dep.ecosystem}). "
                        "Verify its license compatibility manually."
                    ),
                )
            )
            continue

        if repo_is_permissive and _is_strong_copyleft(dep_lic):
            findings.append(
                Finding(
                    file=manifest,
                    line=0,
                    category=CATEGORY_LICENSE,
                    severity="HIGH",
                    rule_id="LICENSE_CONFLICT",
                    message=(
                        f"Dependency '{dep.name}' ({dep.ecosystem}) uses strong copyleft license "
                        f"'{dep_lic}', which conflicts with permissive repository license "
                        f"'{canonical_repo}'. Replace the dependency or change your project license."
                    ),
                )
            )

    return findings
