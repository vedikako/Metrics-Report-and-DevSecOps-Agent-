"""Parse dependency manifests into SBOM components."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([^\s\\;]+)\s*(?:\\)?\s*$"
)


def _purl(ecosystem: str, name: str, version: str) -> str:
    eco = ecosystem.lower()
    if eco == "pypi":
        return f"pkg:pypi/{name}@{version}"
    if eco == "npm":
        return f"pkg:npm/{name}@{version}"
    if eco in ("openssl", "native"):
        return f"pkg:generic/openssl@{version}"
    if eco == "maven":
        return f"pkg:maven/{name}@{version}"
    return f"pkg:generic/{name}@{version}"


def parse_requirements(path: Path) -> list[dict[str, Any]]:
    comps: list[dict[str, Any]] = []
    if not path.is_file():
        return comps
    for line in path.read_text(encoding="utf-8").splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        m = REQ_RE.match(raw)
        if not m:
            continue
        name, version = m.group(1), m.group(2)
        comps.append(
            {
                "name": name,
                "version": version,
                "ecosystem": "PyPI",
                "manifest": path.name,
                "purl": _purl("PyPI", name, version),
            }
        )
    return comps


def parse_package_json(path: Path) -> list[dict[str, Any]]:
    comps: list[dict[str, Any]] = []
    if not path.is_file():
        return comps
    data = json.loads(path.read_text(encoding="utf-8"))
    deps = data.get("dependencies") or {}
    if not isinstance(deps, dict):
        return comps
    for name, version in deps.items():
        ver = str(version).lstrip("^~>=<")
        comps.append(
            {
                "name": name,
                "version": ver,
                "ecosystem": "npm",
                "manifest": path.name,
                "purl": _purl("npm", name, ver),
            }
        )
    return comps


def parse_openssl_version(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    version = path.read_text(encoding="utf-8").strip().splitlines()[0].strip()
    if not version:
        return []
    return [
        {
            "name": "openssl",
            "version": version,
            "ecosystem": "OpenSSL",
            "manifest": path.name,
            "purl": _purl("openssl", "openssl", version),
        }
    ]


def parse_pom_xml(path: Path) -> list[dict[str, Any]]:
    comps: list[dict[str, Any]] = []
    if not path.is_file():
        return comps
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return comps
    root = tree.getroot()
    # Handle default Maven namespace
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"
    for dep in root.iter(f"{ns}dependency"):
        group = dep.findtext(f"{ns}groupId") or ""
        artifact = dep.findtext(f"{ns}artifactId") or ""
        version = dep.findtext(f"{ns}version") or ""
        if not artifact or not version:
            continue
        name = f"{group}:{artifact}" if group else artifact
        comps.append(
            {
                "name": name,
                "version": version,
                "ecosystem": "Maven",
                "manifest": path.name,
                "purl": _purl("maven", name, version),
            }
        )
    return comps


def inventory_repo(repo: Path) -> list[dict[str, Any]]:
    comps: list[dict[str, Any]] = []
    comps.extend(parse_requirements(repo / "requirements.txt"))
    comps.extend(parse_package_json(repo / "package.json"))
    comps.extend(parse_openssl_version(repo / "openssl.version"))
    comps.extend(parse_pom_xml(repo / "pom.xml"))
    return comps
