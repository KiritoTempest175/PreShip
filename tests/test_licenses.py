"""Tests for preship.licenses."""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from preship.licenses import (
    CACHE_TTL_SECONDS,
    HTTP_TIMEOUT_SECONDS,
    _classifier_to_spdx,
    check_conflicts,
    detect_repo_license,
    fetch_license_info,
    parse_node_deps,
    parse_python_deps,
)
from preship.models import Dependency

MIT_TEXT = """MIT License

Copyright (c) 2026 Demo

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction...
"""

APACHE_TEXT = """Apache License
Version 2.0, January 2004
http://www.apache.org/licenses/LICENSE-2.0
"""

GPL3_TEXT = """GNU GENERAL PUBLIC LICENSE
Version 3, 29 June 2007

Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>
"""

GPL2_TEXT = """GNU GENERAL PUBLIC LICENSE
Version 2, June 1991
"""

LGPL3_TEXT = """GNU LESSER GENERAL PUBLIC LICENSE
Version 3, 29 June 2007
"""

LGPL21_TEXT = """GNU LESSER GENERAL PUBLIC LICENSE
Version 2.1, February 1999

Copyright (C) 1991, 1999 Free Software Foundation, Inc.
"""

UNLICENSE_TEXT = """This is free and unencumbered software released into the public domain.

Anyone is free to copy, modify, publish, use, compile, sell, or
distribute this software, either in source code form or as a compiled
binary, for any purpose, commercial or non-commercial, and by any
means.
"""

CC0_TEXT = """Creative Commons Legal Code

CC0 1.0 Universal

    CREATIVE COMMONS CORPORATION IS NOT A LAW FIRM AND DOES NOT PROVIDE
    LEGAL SERVICES. DISTRIBUTION OF THIS DOCUMENT DOES NOT CREATE AN
    ATTORNEY-CLIENT RELATIONSHIP.
"""

BSD3_TEXT = """Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:
1. Redistributions of source code must retain the above copyright notice.
2. Redistributions in binary form must reproduce the above copyright notice.
3. Neither the name of the copyright holder nor the names of its contributors
   may be used to endorse or promote products derived from this software.
"""

BSD2_TEXT = """Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:
1. Redistributions of source code must retain the above copyright notice.
2. Redistributions in binary form must reproduce the above copyright notice.
"""

ISC_TEXT = """ISC License

Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted.
"""

MPL2_TEXT = """Mozilla Public License Version 2.0
==================================
"""


# --------------------------------------------------------------------------- detect_repo_license


@pytest.mark.parametrize(
    ("filename", "text", "expected_spdx"),
    [
        ("LICENSE", MIT_TEXT, "MIT"),
        ("LICENSE.md", APACHE_TEXT, "Apache-2.0"),
        ("LICENSE.txt", GPL3_TEXT, "GPL-3.0"),
        ("COPYING", GPL2_TEXT, "GPL-2.0"),
        ("LICENSE", LGPL3_TEXT, "LGPL-3.0"),
        ("LICENSE", LGPL21_TEXT, "LGPL-2.1"),
        ("LICENSE", UNLICENSE_TEXT, "Unlicense"),
        ("LICENSE", CC0_TEXT, "CC0-1.0"),
        ("LICENSE", BSD3_TEXT, "BSD-3-Clause"),
        ("LICENSE", BSD2_TEXT, "BSD-2-Clause"),
        ("LICENSE", ISC_TEXT, "ISC"),
        ("LICENSE", MPL2_TEXT, "MPL-2.0"),
        ("LICENSE", "SPDX-License-Identifier: Apache-2.0\n", "Apache-2.0"),
    ],
)
def test_detect_repo_license_identifies_common_licenses(
    tmp_path: Path, filename: str, text: str, expected_spdx: str
) -> None:
    (tmp_path / filename).write_text(text, encoding="utf-8")
    spdx, findings = detect_repo_license(tmp_path)
    assert spdx == expected_spdx
    assert findings == []


def test_detect_repo_license_flags_missing_license_as_high(tmp_path: Path) -> None:
    spdx, findings = detect_repo_license(tmp_path)
    assert spdx is None
    assert len(findings) == 1
    f = findings[0]
    assert (f.category, f.severity, f.rule_id, f.file) == (
        "license",
        "HIGH",
        "MISSING_LICENSE",
        "LICENSE",
    )


def test_detect_repo_license_flags_unrecognized_license_as_medium(tmp_path: Path) -> None:
    (tmp_path / "LICENSE.md").write_text(
        "All rights reserved. Custom proprietary terms only.\n",
        encoding="utf-8",
    )
    spdx, findings = detect_repo_license(tmp_path)
    assert spdx == "UNKNOWN"
    assert len(findings) == 1
    f = findings[0]
    assert (f.category, f.severity, f.rule_id, f.file) == (
        "license",
        "MEDIUM",
        "UNRECOGNIZED_LICENSE",
        "LICENSE.md",
    )


# --------------------------------------------------------------------------- manifest parsing


def test_parse_python_deps_from_pyproject_and_requirements(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        """
[project]
name = "sample"
version = "0.1.0"
dependencies = [
    "typer>=0.12.0",
    "httpx[http2]~=0.27.0",
    "tomli>=2.0.0; python_version < '3.11'",
]
""",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        """
# Core dependencies
-r base.txt
--index-url https://pypi.org/simple

typer==0.12.5  # duplicate of pyproject (should deduplicate)
requests>=2.31.0,<3.0.0
pydantic[email]==2.8.0 \\
    --hash=sha256:abcdef
pkg_with_url @ https://example.com/pkg-1.0.whl
""",
        encoding="utf-8",
    )

    deps = parse_python_deps(tmp_path)
    assert [(d.name, d.ecosystem, d.license) for d in deps] == [
        ("typer", "PyPI", "Unknown"),
        ("httpx", "PyPI", "Unknown"),
        ("tomli", "PyPI", "Unknown"),
        ("requests", "PyPI", "Unknown"),
        ("pydantic", "PyPI", "Unknown"),
        ("pkg_with_url", "PyPI", "Unknown"),
    ]


def test_parse_node_deps_from_package_json(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        """
{
  "name": "web-app",
  "dependencies": {
    "react": "^18.3.0",
    "@octokit/rest": "^21.0.0"
  },
  "devDependencies": {
    "typescript": "^5.5.0",
    "react": "^18.3.0"
  }
}
""",
        encoding="utf-8",
    )
    deps = parse_node_deps(tmp_path)
    assert [(d.name, d.ecosystem) for d in deps] == [
        ("react", "npm"),
        ("@octokit/rest", "npm"),
        ("typescript", "npm"),
    ]


def test_parse_manifests_handles_malformed_files_gracefully(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("not = [valid toml", encoding="utf-8")
    (tmp_path / "package.json").write_text("{broken json", encoding="utf-8")
    assert parse_python_deps(tmp_path) == []
    assert parse_node_deps(tmp_path) == []


# --------------------------------------------------------------------------- fetch_license_info


def test_fetch_license_info_uses_local_installed_metadata_offline() -> None:
    deps = [
        Dependency("typer", "PyPI"),
        Dependency("httpx", "PyPI"),
        Dependency("nonexistent-offline-pkg-xyz", "PyPI"),
    ]
    resolved = fetch_license_info(deps, offline=True)
    by_name = {d.name: d.license for d in resolved}
    assert by_name["typer"] == "MIT"
    assert by_name["httpx"] == "BSD-3-Clause"
    assert by_name["nonexistent-offline-pkg-xyz"] == "Unknown"


def test_fetch_license_info_queries_mocked_pypi_and_npm() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://pypi.org/pypi/gpl-pkg/json":
            return httpx.Response(
                200,
                json={
                    "info": {
                        "license": "",
                        "classifiers": [
                            "License :: OSI Approved :: GNU General Public License v3 (GPLv3)"
                        ],
                    }
                },
            )
        if url == "https://pypi.org/pypi/modern-pkg/json":
            return httpx.Response(
                200,
                json={"info": {"license_expression": "Apache-2.0", "license": None, "classifiers": []}},
            )
        if url == "https://registry.npmjs.org/chalk/latest":
            return httpx.Response(200, json={"name": "chalk", "license": "MIT"})
        if url == "https://registry.npmjs.org/legacy-npm/latest":
            return httpx.Response(200, json={"name": "legacy-npm", "license": {"type": "ISC"}})
        if url == "https://registry.npmjs.org/broken-pkg/latest":
            raise httpx.ConnectTimeout("simulated timeout")
        return httpx.Response(404, json={})

    transport = httpx.MockTransport(handler)
    real_client_cls = httpx.Client

    def mock_client_factory(*args, **kwargs) -> httpx.Client:
        kwargs["transport"] = transport
        return real_client_cls(*args, **kwargs)

    deps = [
        Dependency("gpl-pkg", "PyPI"),
        Dependency("modern-pkg", "PyPI"),
        Dependency("chalk", "npm"),
        Dependency("legacy-npm", "npm"),
        Dependency("broken-pkg", "npm"),
        Dependency("missing-pkg", "PyPI"),
    ]

    with patch("preship.licenses.httpx.Client", side_effect=mock_client_factory):
        resolved = fetch_license_info(deps, offline=False)

    assert [(d.name, d.license) for d in resolved] == [
        ("gpl-pkg", "GPL-3.0"),
        ("modern-pkg", "Apache-2.0"),
        ("chalk", "MIT"),
        ("legacy-npm", "ISC"),
        ("broken-pkg", "Unknown"),
        ("missing-pkg", "Unknown"),
    ]


# --------------------------------------------------------------------------- check_conflicts


@pytest.mark.parametrize("repo_lic", ["MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC"])
@pytest.mark.parametrize("copyleft_lic", ["GPL-3.0", "GPL-2.0", "AGPL-3.0"])
def test_check_conflicts_flags_strong_copyleft_in_permissive_repo(
    repo_lic: str, copyleft_lic: str
) -> None:
    deps = [
        Dependency("safe-lib", "PyPI", "MIT"),
        Dependency("copyleft-lib", "PyPI", copyleft_lic),
    ]
    findings = check_conflicts(repo_lic, deps)
    assert len(findings) == 1
    f = findings[0]
    assert (f.category, f.severity, f.rule_id) == ("license", "HIGH", "LICENSE_CONFLICT")
    assert "copyleft-lib" in f.message
    assert copyleft_lic in f.message


def test_check_conflicts_allows_copyleft_in_gpl_repo_and_dual_licenses() -> None:
    deps = [
        Dependency("gpl-dep", "PyPI", "GPL-3.0"),
        Dependency("mit-dep", "PyPI", "MIT"),
    ]
    assert check_conflicts("GPL-3.0", deps) == []

    # Dual license with a permissive option should not conflict with MIT
    dual = [Dependency("dual-lib", "npm", "MIT OR GPL-3.0")]
    assert check_conflicts("MIT", dual) == []


def test_check_conflicts_emits_low_finding_for_unknown_dependency_license() -> None:
    deps = [Dependency("mystery-pkg", "npm", "Unknown")]
    findings = check_conflicts("MIT", deps)
    assert len(findings) == 1
    f = findings[0]
    assert (f.category, f.severity, f.rule_id, f.file) == (
        "license",
        "LOW",
        "UNKNOWN_DEP_LICENSE",
        "package.json",
    )


@pytest.mark.parametrize(
    ("classifier", "expected_spdx"),
    [
        ("License :: OSI Approved :: GNU Lesser General Public License v2 or later (LGPLv2+)", "LGPL-2.1"),
        ("License :: OSI Approved :: GNU Lesser General Public License v3 or later (LGPLv3+)", "LGPL-3.0"),
        ("License :: OSI Approved :: GNU Library or Lesser General Public License (LGPL)", "LGPL-2.1"),
        ("License :: OSI Approved :: GNU General Public License v2 or later (GPLv2+)", "GPL-2.0"),
        ("License :: OSI Approved :: GNU General Public License v3 (GPLv3)", "GPL-3.0"),
        ("License :: OSI Approved :: GNU Affero General Public License v3 or later (AGPLv3+)", "AGPL-3.0"),
        ("License :: OSI Approved :: Mozilla Public License 1.1 (MPL 1.1)", "MPL-1.1"),
        ("License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)", "MPL-2.0"),
        ("License :: OSI Approved :: BSD License", "BSD-3-Clause"),
        ("License :: OSI Approved :: The Unlicense (Unlicense)", "Unlicense"),
        ("License :: OSI Approved :: CC0 1.0 Universal (CC0 1.0) Public Domain Dedication", "CC0-1.0"),
        ("License :: OSI Approved :: Eclipse Public License 2.0 (EPL-2.0)", "Unknown"),
        ("License :: Other :: Permit License", "Unknown"),
        ("License :: Other :: Misc License", "Unknown"),
    ],
)
def test_classifier_to_spdx_maps_lgpl_mpl_and_unknown_accurately(
    classifier: str, expected_spdx: str
) -> None:
    assert _classifier_to_spdx([classifier]) == expected_spdx


def test_mit_repo_allows_lgpl_dependency_and_blocks_gpl3_dependency() -> None:
    lgpl_findings = check_conflicts("MIT", [Dependency("lgpl-lib", "PyPI", "LGPL-2.1")])
    assert not any(f.severity == "HIGH" for f in lgpl_findings)

    gpl_findings = check_conflicts("MIT", [Dependency("gpl-lib", "PyPI", "GPL-3.0")])
    assert len(gpl_findings) == 1
    assert (gpl_findings[0].severity, gpl_findings[0].rule_id) == ("HIGH", "LICENSE_CONFLICT")


def test_requirements_only_repo_reports_requirements_txt_as_finding_file(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("mystery-req-pkg==1.0.0\n", encoding="utf-8")
    deps = parse_python_deps(tmp_path)
    assert len(deps) == 1
    assert deps[0].source == "requirements.txt"

    resolved = fetch_license_info(deps, offline=True)
    assert resolved[0].source == "requirements.txt"

    findings = check_conflicts("MIT", resolved)
    assert len(findings) == 1
    assert findings[0].file == "requirements.txt"
    assert findings[0].rule_id == "UNKNOWN_DEP_LICENSE"


def test_http_timeout_is_3_seconds() -> None:
    assert HTTP_TIMEOUT_SECONDS == 3.0


def test_license_cache_hit_offline_ttl_and_bypass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("PRESHIP_CACHE_DIR", str(cache_dir))

    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if str(request.url) == "https://registry.npmjs.org/cached-pkg/latest":
            return httpx.Response(200, json={"name": "cached-pkg", "license": "MIT"})
        return httpx.Response(404, json={})

    transport = httpx.MockTransport(handler)
    real_client_cls = httpx.Client

    def mock_client_factory(*args, **kwargs) -> httpx.Client:
        kwargs["transport"] = transport
        return real_client_cls(*args, **kwargs)

    deps = [Dependency("cached-pkg", "npm"), Dependency("missing-pkg", "npm")]
    with patch("preship.licenses.httpx.Client", side_effect=mock_client_factory):
        first = fetch_license_info(deps, offline=False)

    assert [(d.name, d.license) for d in first] == [("cached-pkg", "MIT"), ("missing-pkg", "Unknown")]
    assert calls == 2

    cache_file = cache_dir / "licenses.json"
    assert cache_file.is_file()
    raw = json.loads(cache_file.read_text(encoding="utf-8"))
    assert "npm:cached-pkg" in raw
    assert raw["npm:cached-pkg"]["license"] == "MIT"
    assert "npm:missing-pkg" not in raw

    # Offline run reads cache without any network call
    with patch("preship.licenses.httpx.Client", side_effect=AssertionError("unexpected network")):
        offline_hit = fetch_license_info([Dependency("cached-pkg", "npm")], offline=True)
    assert offline_hit[0].license == "MIT"

    # use_cache=False bypasses cache and queries network again
    with patch("preship.licenses.httpx.Client", side_effect=mock_client_factory):
        bypassed = fetch_license_info([Dependency("cached-pkg", "npm")], offline=False, use_cache=False)
    assert bypassed[0].license == "MIT"
    assert calls == 3

    # Expired cache entry (> 7 days) is ignored and re-fetched
    raw["npm:cached-pkg"]["ts"] = time.time() - CACHE_TTL_SECONDS - 60
    cache_file.write_text(json.dumps(raw), encoding="utf-8")
    with patch("preship.licenses.httpx.Client", side_effect=mock_client_factory):
        refetched = fetch_license_info([Dependency("cached-pkg", "npm")], offline=False)
    assert refetched[0].license == "MIT"
    assert calls == 4


def test_license_cache_ignores_corrupt_and_unwritable_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    (cache_dir / "licenses.json").write_text("{corrupt json", encoding="utf-8")
    monkeypatch.setenv("PRESHIP_CACHE_DIR", str(cache_dir))

    # Corrupt cache never crashes offline or online
    res = fetch_license_info([Dependency("nonexistent-pkg-cache-test", "PyPI")], offline=True)
    assert res[0].license == "Unknown"

    # Point PRESHIP_CACHE_DIR to an existing regular file so mkdir/write raises OSError
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("PRESHIP_CACHE_DIR", str(blocker))

    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"name": "pkg", "license": "MIT"}))
    real_client_cls = httpx.Client

    def mock_client_factory(*args, **kwargs) -> httpx.Client:
        kwargs["transport"] = transport
        return real_client_cls(*args, **kwargs)

    with patch("preship.licenses.httpx.Client", side_effect=mock_client_factory):
        res2 = fetch_license_info([Dependency("pkg", "npm")], offline=False)
    assert res2[0].license == "MIT"


def test_identify_license_text_handles_agpl_and_ignores_late_gpl_mentions() -> None:
    from preship.licenses import identify_license_text

    agpl = "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n"
    assert identify_license_text(agpl) == "AGPL-3.0"

    late_gpl = ("Custom proprietary preamble. " * 25) + "Compatible with GNU General Public License Version 3."
    assert identify_license_text(late_gpl) == "UNKNOWN"

    assert identify_license_text("BSD 3-Clause License header only\n" + ("x " * 50)) == "BSD-3-Clause"
    assert identify_license_text("BSD 2-Clause License header only\n" + ("x " * 50)) == "BSD-2-Clause"

    lgpl3_ref_lgpl21 = (
        "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"
        "This version incorporates terms of Version 2.1 of the GNU Lesser General Public License.\n"
    )
    assert identify_license_text(lgpl3_ref_lgpl21) == "LGPL-3.0"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("GPL-3.0-only", "GPL-3.0"),
        ("GPL-3.0-or-later", "GPL-3.0"),
        ("GPL-3.0+", "GPL-3.0"),
        ("GPLv3+", "GPL-3.0"),
        ("GPL-2.0-only", "GPL-2.0"),
        ("GPL-2.0-or-later", "GPL-2.0"),
        ("GPL-2.0+", "GPL-2.0"),
        ("GPLv2+", "GPL-2.0"),
        ("LGPL-3.0-only", "LGPL-3.0"),
        ("LGPL-3.0-or-later", "LGPL-3.0"),
        ("LGPL-2.1-only", "LGPL-2.1"),
        ("LGPL-2.1-or-later", "LGPL-2.1"),
        ("LGPLv2+", "LGPL-2.1"),
        ("AGPL-3.0-only", "AGPL-3.0"),
        ("AGPL-3.0-or-later", "AGPL-3.0"),
    ],
)
def test_normalize_license_value_strips_only_or_later_and_plus_suffixes(
    raw: str, expected: str
) -> None:
    from preship.licenses import normalize_license_value

    assert normalize_license_value(raw) == expected


def test_fetch_license_info_handles_client_init_oserror() -> None:
    with patch("preship.licenses.httpx.Client", side_effect=OSError("no sockets")):
        resolved = fetch_license_info([Dependency("mystery-pkg", "npm")], offline=False)
    assert resolved == [Dependency("mystery-pkg", "npm", "Unknown")]


def test_malformed_shapes_and_local_name_normalization(tmp_path: Path) -> None:
    from preship.licenses import _extract_npm_license, _resolve_local_python_license

    (tmp_path / "pyproject.toml").write_text('project = "not-a-table"\n', encoding="utf-8")
    (tmp_path / "package.json").write_text("[]", encoding="utf-8")
    assert parse_python_deps(tmp_path) == []
    assert parse_node_deps(tmp_path) == []

    assert _extract_npm_license({"licenses": [{"type": "MIT"}, 42, {"type": "Apache-2.0"}]}) == "MIT OR Apache-2.0"
    assert _extract_npm_license({"license": 123, "licenses": "bad"}) == "Unknown"

    assert _resolve_local_python_license("Typer") == "MIT"
    assert _resolve_local_python_license("preship_cli") == "MIT"

    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"info": "bad"}))
    real_client_cls = httpx.Client

    def mock_client_factory(*args, **kwargs) -> httpx.Client:
        kwargs["transport"] = transport
        return real_client_cls(*args, **kwargs)

    with patch("preship.licenses.httpx.Client", side_effect=mock_client_factory):
        assert fetch_license_info([Dependency("weird-pypi", "PyPI")], offline=False)[0].license == "Unknown"
