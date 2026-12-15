"""License & dependency compliance auditor.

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
import os
import re
import time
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

HTTP_TIMEOUT_SECONDS = 3.0
MAX_CONCURRENT_REQUESTS = 8
CACHE_TTL_SECONDS = 7 * 24 * 60 * 60

# PEP 508 package name at the start of a requirement specifier
_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._\-]*[A-Za-z0-9])?)")
_SPDX_HEADER_RE = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-+]+)", re.IGNORECASE)
_ALIAS_SUFFIX_RE = re.compile(r"(-only|-or-later|\+)$")

_CLF_V3_RE = re.compile(r"(?:\bv?3(?:\.0)?\b|(?:a|l)?gplv3)")
_CLF_V2_RE = re.compile(r"(?:\bv?2(?:\.[01])?\b|gplv2)")
_CLF_AGPL_RE = re.compile(r"\b(?:affero|agpl(?:v\d+)?)\b")
_CLF_LGPL_RE = re.compile(r"\b(?:lesser|lgpl(?:v\d+)?)\b")
_CLF_GPL_RE = re.compile(r"\b(?:gnu general public license|gpl(?:v\d+)?)\b")
_CLF_APACHE_RE = re.compile(r"\bapache\b")
_CLF_OLD_APACHE_RE = re.compile(r"\b1\.[01]\b")
_CLF_MIT_RE = re.compile(r"\bmit\b")
_CLF_BSD_RE = re.compile(r"\bbsd\b")
_CLF_BSD2_RE = re.compile(r"\b2-clause\b|\bsimplified\b")
_CLF_ISC_RE = re.compile(r"\bisc\b")
_CLF_MPL_RE = re.compile(r"\b(?:mozilla public license|mpl)\b")
_CLF_MPL2_RE = re.compile(r"\b2\.0\b")
_CLF_MPL11_RE = re.compile(r"\b1\.1\b")
_CLF_PSF_RE = re.compile(r"\bpython software foundation\b")
_CLF_UNLICENSE_RE = re.compile(r"\bunlicense\b")
_CLF_CC0_RE = re.compile(r"\bcc0\b")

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
    "mpl-1.1": "MPL-1.1",
    "mpl 1.1": "MPL-1.1",
    "mozilla public license 1.1": "MPL-1.1",
    "mozilla public license 1.1 (mpl 1.1)": "MPL-1.1",
    "gpl-3.0": "GPL-3.0",
    "gplv3": "GPL-3.0",
    "gpl 3": "GPL-3.0",
    "gpl-3": "GPL-3.0",
    "gnu general public license v3": "GPL-3.0",
    "gnu general public license v3 (gplv3)": "GPL-3.0",
    "gpl-2.0": "GPL-2.0",
    "gplv2": "GPL-2.0",
    "gpl 2": "GPL-2.0",
    "gpl-2": "GPL-2.0",
    "gnu general public license v2": "GPL-2.0",
    "gnu general public license v2 (gplv2)": "GPL-2.0",
    "lgpl-3.0": "LGPL-3.0",
    "lgplv3": "LGPL-3.0",
    "lgpl-2.1": "LGPL-2.1",
    "lgplv2": "LGPL-2.1",
    "agpl-3.0": "AGPL-3.0",
    "agplv3": "AGPL-3.0",
    "gnu affero general public license v3": "AGPL-3.0",
    "psf-2.0": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
    "unlicense": "Unlicense",
    "the unlicense": "Unlicense",
    "the unlicense (unlicense)": "Unlicense",
    "0bsd": "0BSD",
    "cc0-1.0": "CC0-1.0",
    "cc0": "CC0-1.0",
    "cc0 1.0 universal": "CC0-1.0",
    "cc0 1.0 universal (cc0 1.0) public domain dedication": "CC0-1.0",
    "creative commons zero v1.0 universal": "CC0-1.0",
}


def _as_dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list:
    return value if isinstance(value, list) else []


def _lookup_alias(value: str) -> str | None:
    key = _ALIAS_SUFFIX_RE.sub("", value.strip().lower())
    return _LICENSE_ALIASES.get(key)


def _normalize_py_name(name: str) -> str:
    """PEP 503 normalized package name."""
    return re.sub(r"[-_.]+", "-", name).strip().lower()


# Ordered table of (spdx_id, required_full_groups, required_header_groups).
# Each group is a tuple of alternative phrases (prefix '^' checks startswith);
# every group in a rule must match. Evaluated in priority order.
_LICENSE_TEXT_RULES: tuple[
    tuple[str, tuple[tuple[str, ...], ...], tuple[tuple[str, ...], ...]], ...
] = (
    ("AGPL-3.0", (("gnu affero general public license",), ("version 3",)), ()),
    (
        "LGPL-3.0",
        (("gnu lesser general public license", "gnu library general public license"), ("version 3",)),
        (),
    ),
    (
        "LGPL-2.1",
        (("gnu lesser general public license", "gnu library general public license"), ("version 2.1", "version 2,")),
        (),
    ),
    ("GPL-3.0", (), (("gnu general public license",), ("version 3",))),
    ("GPL-2.0", (), (("gnu general public license",), ("version 2",))),
    ("Apache-2.0", (("apache license",), ("version 2.0", "apache.org/licenses/license-2.0")), ()),
    ("MPL-2.0", (("mozilla public license",), ("version 2.0",)), ()),
    ("MPL-2.0", (("mozilla public license",),), (("2.0",),)),
    ("MIT", (("permission is hereby granted, free of charge, to any person obtaining a copy",),), ()),
    ("MIT", (), (("^mit license", "the mit license"),)),
    (
        "ISC",
        (("permission to use, copy, modify, and/or distribute this software for any purpose with or without fee",),),
        (),
    ),
    ("ISC", (), (("^isc license",),)),
    (
        "BSD-3-Clause",
        (
            ("redistribution and use in source and binary forms, with or without modification",),
            ("neither the name", "endorse or promote products derived from this software"),
        ),
        (),
    ),
    (
        "BSD-3-Clause",
        (("redistribution and use in source and binary forms, with or without modification",),),
        (("bsd 3-clause", "bsd-3-clause"),),
    ),
    (
        "BSD-2-Clause",
        (("redistribution and use in source and binary forms, with or without modification",),),
        (),
    ),
    ("BSD-3-Clause", (), (("bsd 3-clause", "bsd-3-clause"),)),
    ("BSD-2-Clause", (), (("bsd 2-clause", "bsd-2-clause"),)),
    ("Unlicense", (("this is free and unencumbered software released into the public domain",),), ()),
    ("Unlicense", (), (("^the unlicense", "unlicense.org"),)),
    ("CC0-1.0", (("cc0 1.0 universal",),), ()),
    ("CC0-1.0", (("creative commons",), ("public domain dedication", "cc0 1.0")), ()),
)


def _phrase_matches(haystack: str, phrase: str) -> bool:
    if phrase.startswith("^"):
        return haystack.startswith(phrase[1:])
    return phrase in haystack


def identify_license_text(text: str) -> str:
    """Identify a license SPDX ID from full license text or header."""
    if not text or not text.strip():
        return "UNKNOWN"

    spdx_match = _SPDX_HEADER_RE.search(text)
    if spdx_match:
        mapped = _lookup_alias(spdx_match.group(1))
        if mapped:
            return mapped

    short = " ".join(text.strip().split())
    if len(short) <= 80:
        mapped = _lookup_alias(short)
        if mapped:
            return mapped

    normalized = " ".join(text.lower().split())
    header = normalized[:400]
    for spdx_id, full_groups, header_groups in _LICENSE_TEXT_RULES:
        if all(any(_phrase_matches(normalized, p) for p in group) for group in full_groups) and all(
            any(_phrase_matches(header, p) for p in group) for group in header_groups
        ):
            return spdx_id

    return "UNKNOWN"


def _find_license_file(root: Path) -> Path | None:
    """Locate the repository license file in ``root``."""
    for name in LICENSE_CANDIDATES:
        candidate = root / name
        if candidate.is_file():
            return candidate
    # Case-insensitive fallback for case-sensitive filesystems
    lower_targets = {c.lower(): i for i, c in enumerate(LICENSE_CANDIDATES)}
    try:
        matches = [
            (lower_targets[entry.name.lower()], entry)
            for entry in root.iterdir()
            if entry.is_file() and entry.name.lower() in lower_targets
        ]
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

    def add(pkg_name: str | None, source: str) -> None:
        if not pkg_name:
            return
        norm = _normalize_py_name(pkg_name)
        if norm and norm not in seen:
            seen.add(norm)
            deps.append(Dependency(name=pkg_name, ecosystem="PyPI", license="Unknown", source=source))

    pyproject_path = root / "pyproject.toml"
    if pyproject_path.is_file():
        try:
            data = _as_dict(tomllib.loads(pyproject_path.read_text(encoding="utf-8", errors="replace")))
        except (tomllib.TOMLDecodeError, OSError):
            data = {}
        for entry in _as_list(_as_dict(data.get("project")).get("dependencies")):
            if isinstance(entry, str):
                add(_extract_pep508_name(entry), "pyproject.toml")
        poetry_deps = _as_dict(_as_dict(_as_dict(data.get("tool")).get("poetry")).get("dependencies"))
        for pkg in poetry_deps:
            if isinstance(pkg, str) and pkg.lower() != "python":
                add(pkg, "pyproject.toml")

    req_path = root / "requirements.txt"
    if req_path.is_file():
        try:
            req_text = req_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            req_text = ""
        for line in _iter_requirements_lines(req_text):
            add(_extract_pep508_name(line), "requirements.txt")

    return deps


def parse_node_deps(root_path: str | Path) -> list[Dependency]:
    """Parse Node.js ``dependencies`` and ``devDependencies`` from ``package.json``."""
    pkg_json = Path(root_path) / "package.json"
    if not pkg_json.is_file():
        return []
    try:
        data = _as_dict(json.loads(pkg_json.read_text(encoding="utf-8", errors="replace")))
    except (json.JSONDecodeError, OSError):
        return []

    seen: set[str] = set()
    deps: list[Dependency] = []
    for section in ("dependencies", "devDependencies"):
        for name in _as_dict(data.get(section)):
            if isinstance(name, str) and name.strip() and name not in seen:
                seen.add(name)
                deps.append(
                    Dependency(name=name.strip(), ecosystem="npm", license="Unknown", source="package.json")
                )
    return deps


# --------------------------------------------------------------------------- license resolution


def _classifier_to_spdx(classifiers: Sequence[str]) -> str:
    """Extract an SPDX identifier from Trove ``License :: ...`` classifiers."""
    for clf in classifiers:
        if not isinstance(clf, str) or not clf.startswith("License ::"):
            continue
        low = clf.rsplit("::", 1)[-1].strip().lower()
        alias = _lookup_alias(low)
        if alias:
            return alias
        if _CLF_AGPL_RE.search(low):
            if _CLF_V3_RE.search(low):
                return "AGPL-3.0"
        elif _CLF_LGPL_RE.search(low):
            return "LGPL-3.0" if _CLF_V3_RE.search(low) else "LGPL-2.1"
        elif _CLF_GPL_RE.search(low):
            if _CLF_V3_RE.search(low):
                return "GPL-3.0"
            if _CLF_V2_RE.search(low):
                return "GPL-2.0"
        elif _CLF_APACHE_RE.search(low):
            if not _CLF_OLD_APACHE_RE.search(low):
                return "Apache-2.0"
        elif _CLF_MIT_RE.search(low):
            return "MIT"
        elif _CLF_BSD_RE.search(low):
            return "BSD-2-Clause" if _CLF_BSD2_RE.search(low) else "BSD-3-Clause"
        elif _CLF_ISC_RE.search(low):
            return "ISC"
        elif _CLF_MPL_RE.search(low):
            if _CLF_MPL2_RE.search(low):
                return "MPL-2.0"
            if _CLF_MPL11_RE.search(low):
                return "MPL-1.1"
        elif _CLF_PSF_RE.search(low):
            return "PSF-2.0"
        elif _CLF_UNLICENSE_RE.search(low):
            return "Unlicense"
        elif _CLF_CC0_RE.search(low):
            return "CC0-1.0"
    return "Unknown"


def normalize_license_value(raw: str | None, classifiers: Sequence[str] = ()) -> str:
    """Normalize raw registry/wheel license metadata into a clean SPDX identifier."""
    if raw and isinstance(raw, str):
        cleaned = raw.strip()
        if cleaned and cleaned.lower() not in {"unknown", "none", "null", "other/proprietary"}:
            # Single-line SPDX expression or common alias
            if "\n" not in cleaned and len(cleaned) <= 100:
                alias = _lookup_alias(cleaned)
                if alias:
                    return alias
                # Normalize compound expressions like "MIT OR Apache-2.0"
                if " OR " in cleaned or " AND " in cleaned:
                    return cleaned.strip("()")
                # Accept clean SPDX-looking tokens (e.g. "BSD-3-Clause", "PSF-2.0")
                if re.fullmatch(r"[A-Za-z0-9.\-+]+", cleaned):
                    return _lookup_alias(cleaned) or cleaned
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
    if not pkg_name:
        return "Unknown"
    try:
        meta = importlib.metadata.metadata(pkg_name)
    except importlib.metadata.PackageNotFoundError:
        return "Unknown"
    classifiers = meta.get_all("Classifier") or []
    for field in ("License-Expression", "License"):
        resolved = normalize_license_value(meta.get(field), classifiers=classifiers)
        if resolved != "Unknown":
            return resolved
    return _classifier_to_spdx(classifiers)


def _extract_npm_entry(raw: object) -> str:
    if isinstance(raw, str):
        return normalize_license_value(raw)
    raw_type = _as_dict(raw).get("type")
    return normalize_license_value(raw_type) if isinstance(raw_type, str) else "Unknown"


def _extract_npm_license(payload: dict) -> str:
    """Extract normalized license from npm registry JSON."""
    single = _extract_npm_entry(payload.get("license"))
    if single != "Unknown":
        return single
    parts: list[str] = []
    for item in _as_list(payload.get("licenses")):
        norm = _extract_npm_entry(item)
        if norm != "Unknown" and norm not in parts:
            parts.append(norm)
    return " OR ".join(parts) if parts else "Unknown"


def _fetch_remote_one(dep: Dependency, client: httpx.Client) -> str:
    """Query PyPI or npm registry for a single dependency's license."""
    try:
        if dep.ecosystem == "PyPI":
            url = f"https://pypi.org/pypi/{_normalize_py_name(dep.name)}/json"
            resp = client.get(url)
            if resp.status_code != 200:
                return "Unknown"
            info = _as_dict(_as_dict(resp.json()).get("info"))
            classifiers = _as_list(info.get("classifiers"))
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
            return _extract_npm_license(_as_dict(resp.json()))
    except (httpx.HTTPError, ValueError, KeyError, TypeError, OSError):
        return "Unknown"
    return "Unknown"


def _cache_file() -> Path:
    cache_dir = os.environ.get("PRESHIP_CACHE_DIR", "").strip()
    base = Path(cache_dir) if cache_dir else Path.home() / ".cache" / "preship"
    return base / "licenses.json"


def _cache_key(dep: Dependency) -> str:
    name = _normalize_py_name(dep.name) if dep.ecosystem == "PyPI" else dep.name.strip()
    return f"{dep.ecosystem}:{name}"


def _load_license_cache() -> dict[str, dict[str, object]]:
    try:
        raw = json.loads(_cache_file().read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, dict)}
    except (OSError, ValueError, TypeError):
        pass
    return {}


def _get_cached_license(cache: dict[str, dict[str, object]], dep: Dependency, now: float) -> str | None:
    entry = cache.get(_cache_key(dep))
    if not isinstance(entry, dict):
        return None
    lic = entry.get("license")
    ts = entry.get("ts")
    if (
        isinstance(lic, str)
        and lic
        and lic != "Unknown"
        and isinstance(ts, (int, float))
        and 0 <= now - float(ts) <= CACHE_TTL_SECONDS
    ):
        return lic
    return None


def _save_license_cache(cache: dict[str, dict[str, object]]) -> None:
    try:
        path = _cache_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    except (OSError, ValueError, TypeError):
        pass


def fetch_license_info(
    deps: Iterable[Dependency],
    offline: bool = False,
    *,
    use_cache: bool = True,
) -> list[Dependency]:
    """Resolve licenses for ``deps`` via local metadata, disk cache, then PyPI/npm registries."""
    dep_list = list(deps)
    if not dep_list:
        return []

    now = time.time()
    cache = _load_license_cache() if use_cache else {}
    resolved: dict[Dependency, str] = {}
    unresolved: list[Dependency] = []

    for dep in dict.fromkeys(dep_list):
        existing = normalize_license_value(dep.license) if dep.license and dep.license != "Unknown" else "Unknown"
        if existing != "Unknown":
            resolved[dep] = existing
            continue
        local_lic = _resolve_local_python_license(dep.name) if dep.ecosystem == "PyPI" else "Unknown"
        if local_lic != "Unknown":
            resolved[dep] = local_lic
            continue
        cached_lic = _get_cached_license(cache, dep, now) if use_cache else None
        if cached_lic is not None:
            resolved[dep] = cached_lic
            continue
        resolved[dep] = "Unknown"
        unresolved.append(dep)

    if unresolved and not offline:
        max_workers = min(MAX_CONCURRENT_REQUESTS, len(unresolved))
        cache_dirty = False
        try:
            with (
                httpx.Client(timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=True) as client,
                ThreadPoolExecutor(max_workers=max_workers) as pool,
            ):
                results = pool.map(lambda d: _fetch_remote_one(d, client), unresolved)
                for dep, lic in zip(unresolved, results, strict=True):
                    resolved[dep] = lic
                    if use_cache and lic != "Unknown":
                        cache[_cache_key(dep)] = {"license": lic, "ts": now}
                        cache_dirty = True
        except (httpx.HTTPError, OSError):
            pass
        if cache_dirty:
            _save_license_cache(cache)

    return [
        Dependency(name=dep.name, ecosystem=dep.ecosystem, license=resolved[dep], source=dep.source)
        for dep in dep_list
    ]


# --------------------------------------------------------------------------- conflict matrix


def _is_strong_copyleft(spdx: str) -> bool:
    """True if ``spdx`` requires strong copyleft obligations (not satisfied by an OR alternative)."""
    token = spdx.strip(" ()")
    if not token or token in PERMISSIVE_LICENSES:
        return False
    if token in STRONG_COPYLEFT_LICENSES:
        return True
    # Dual-licensed expressions like "MIT OR GPL-3.0" allow choosing the permissive option
    if " OR " in token:
        return all(_is_strong_copyleft(opt) for opt in token.split(" OR ") if opt.strip(" ()"))
    if " AND " in token:
        return any(_is_strong_copyleft(part) for part in token.split(" AND ") if part.strip(" ()"))
    aliased = _lookup_alias(token)
    if aliased in STRONG_COPYLEFT_LICENSES:
        return True
    return token.upper().startswith(("GPL-2", "GPL-3", "AGPL-3"))


def _manifest_for_ecosystem(ecosystem: str) -> str:
    return "package.json" if ecosystem == "npm" else "pyproject.toml"


def check_conflicts(repo_license: str | None, deps: Iterable[Dependency]) -> list[Finding]:
    """Compare dependency licenses against ``repo_license`` and return findings."""
    findings: list[Finding] = []
    canonical_repo = normalize_license_value(repo_license) if repo_license else None
    repo_is_permissive = canonical_repo in PERMISSIVE_LICENSES

    for dep in deps:
        dep_lic = (dep.license or "").strip()
        manifest = dep.source or _manifest_for_ecosystem(dep.ecosystem)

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
