"""Tests for preship.licenses (Member B)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from preship.licenses import (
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
