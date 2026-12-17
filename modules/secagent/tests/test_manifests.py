"""Manifest parsers."""

from __future__ import annotations

from pathlib import Path

from secagent.tools.manifests import (
    inventory_repo,
    parse_openssl_version,
    parse_package_json,
    parse_requirements,
)


def test_parse_requirements(tmp_path: Path) -> None:
    p = tmp_path / "requirements.txt"
    p.write_text("requests==2.19.1\n# comment\ngnureadline==8.1.2\n", encoding="utf-8")
    comps = parse_requirements(p)
    assert {(c["name"], c["version"]) for c in comps} == {
        ("requests", "2.19.1"),
        ("gnureadline", "8.1.2"),
    }
    assert all(c["ecosystem"] == "PyPI" for c in comps)


def test_parse_package_json(tmp_path: Path) -> None:
    p = tmp_path / "package.json"
    p.write_text(
        '{"dependencies": {"lodash": "4.17.15"}}',
        encoding="utf-8",
    )
    comps = parse_package_json(p)
    assert comps == [
        {
            "name": "lodash",
            "version": "4.17.15",
            "ecosystem": "npm",
            "manifest": "package.json",
            "purl": "pkg:npm/lodash@4.17.15",
        }
    ]


def test_parse_openssl_version(tmp_path: Path) -> None:
    p = tmp_path / "openssl.version"
    p.write_text("1.0.1f\n", encoding="utf-8")
    comps = parse_openssl_version(p)
    assert comps[0]["name"] == "openssl"
    assert comps[0]["version"] == "1.0.1f"


def test_inventory_sample(sample_dir: Path) -> None:
    comps = inventory_repo(sample_dir)
    names = {c["name"] for c in comps}
    assert {"requests", "gnureadline", "lodash", "openssl"} <= names
