"""Offline vulnerability cache reader (and optional OSV query)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from secagent.paths import find_repo_root, vuln_cache_dir


def _cache_files(cache_dir: Path) -> list[Path]:
    if not cache_dir.is_dir():
        return []
    return sorted(cache_dir.glob("*.json"))


def load_cache_records(cache_dir: Path | None = None) -> list[dict[str, Any]]:
    directory = cache_dir or vuln_cache_dir()
    records = []
    for path in _cache_files(directory):
        data = json.loads(path.read_text(encoding="utf-8"))
        data["_cache_file"] = path.name
        records.append(data)
    return records


def match_component(
    component: dict[str, Any],
    records: list[dict[str, Any]],
) -> dict[str, Any] | None:
    name = (component.get("name") or "").lower()
    version = component.get("version") or ""
    eco = (component.get("ecosystem") or "").lower()
    for rec in records:
        r_name = (rec.get("package") or "").lower()
        r_ver = rec.get("version") or ""
        r_eco = (rec.get("ecosystem") or "").lower()
        if r_name != name:
            continue
        if r_ver and version and r_ver != version:
            continue
        if r_eco and eco and r_eco not in (eco, eco.replace("openssl", "openssl")):
            # Allow OpenSSL / openssl match; npm/PyPI must match loosely
            if not (
                ("openssl" in r_eco and "openssl" in eco)
                or r_eco == eco
            ):
                continue
        return rec
    # Fallback: name + version only
    for rec in records:
        if (rec.get("package") or "").lower() == name and (rec.get("version") or "") == version:
            return rec
    return None


def findings_from_record(
    component: dict[str, Any],
    record: dict[str, Any],
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for f in record.get("findings") or []:
        if not isinstance(f, dict):
            continue
        cve = f.get("cve")
        if not cve:
            continue
        out.append(
            {
                "purl": component.get("purl"),
                "name": component.get("name"),
                "version": component.get("version"),
                "cve": cve,
                "cvss": f.get("cvss"),
                "severity": f.get("severity"),
                "fixed_versions": list(f.get("fixed_versions") or []),
                "summary": f.get("summary"),
                "source": "cache",
                "retrieval_date": f.get("retrieval_date") or record.get("retrieval_date"),
            }
        )
    return out


def lookup_cache(
    components: list[dict[str, Any]],
    cache_dir: Path | None = None,
) -> list[dict[str, Any]]:
    records = load_cache_records(cache_dir)
    findings: list[dict[str, Any]] = []
    for comp in components:
        rec = match_component(comp, records)
        if rec:
            findings.extend(findings_from_record(comp, rec))
    return findings


def query_osv(
    components: list[dict[str, Any]],
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    """Optional live OSV lookup. Disabled in tests."""
    findings: list[dict[str, Any]] = []
    eco_map = {
        "pypi": "PyPI",
        "npm": "npm",
        "maven": "Maven",
    }
    with httpx.Client(timeout=timeout) as client:
        for comp in components:
            eco = (comp.get("ecosystem") or "").lower()
            osv_eco = eco_map.get(eco)
            if not osv_eco:
                # OpenSSL: query Debian package as a stand-in when explicitly enabled
                if "openssl" in eco or comp.get("name") == "openssl":
                    body = {
                        "package": {"name": "openssl", "ecosystem": "Debian"},
                        "version": f"{comp.get('version')}-1",
                    }
                else:
                    continue
            else:
                body = {
                    "package": {"name": comp.get("name"), "ecosystem": osv_eco},
                    "version": comp.get("version"),
                }
            try:
                resp = client.post("https://api.osv.dev/v1/query", json=body)
                resp.raise_for_status()
                data = resp.json()
            except Exception:
                continue
            for vuln in data.get("vulns") or []:
                cve = vuln.get("id")
                aliases = vuln.get("aliases") or []
                for a in aliases:
                    if str(a).startswith("CVE-"):
                        cve = a
                        break
                if isinstance(cve, str) and cve.startswith("DEBIAN-CVE-"):
                    cve = cve.replace("DEBIAN-", "", 1)
                fixed: list[str] = []
                for aff in vuln.get("affected") or []:
                    for rng in aff.get("ranges") or []:
                        for ev in rng.get("events") or []:
                            if "fixed" in ev:
                                fixed.append(ev["fixed"])
                findings.append(
                    {
                        "purl": comp.get("purl"),
                        "name": comp.get("name"),
                        "version": comp.get("version"),
                        "cve": cve,
                        "cvss": None,
                        "fixed_versions": sorted(set(fixed)),
                        "summary": vuln.get("summary"),
                        "source": "osv",
                    }
                )
    return findings


def scan_components(
    components: list[dict[str, Any]],
    *,
    osv_enabled: bool = False,
    cache_dir: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    root = repo_root or find_repo_root()
    directory = cache_dir or vuln_cache_dir(root)
    findings = lookup_cache(components, directory)
    source = "cache"
    if osv_enabled:
        try:
            osv_findings = query_osv(components)
            # Prefer cache; extend with OSV ids not already present
            seen = {(f.get("purl"), f.get("cve")) for f in findings}
            for f in osv_findings:
                key = (f.get("purl"), f.get("cve"))
                if key not in seen:
                    findings.append(f)
                    seen.add(key)
            source = "cache+osv" if findings else "osv"
        except Exception as exc:  # noqa: BLE001
            return {
                "findings": findings,
                "source": "cache",
                "osv_error": str(exc),
            }
    return {"findings": findings, "source": source}
