"""Fixed versions from the vulnerability cache and good-versions.json.

good-versions.json is read-only. A version is usable only when it appears in
one of those two sources.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from secagent.git_safety import GitSafetyError
from secagent.tools.evidence import (
    STILL_OPEN,
    UNKNOWN,
    count_verdicts,
    judge_all,
    version_key,
)
from secagent.tools.vuln_cache import load_cache_records

_VERSION_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")


def is_version_token(value: str) -> bool:
    return bool(value) and bool(_VERSION_TOKEN.fullmatch(value))


def load_good_versions(repo: Path) -> dict[str, str]:
    """Read good-versions.json. Never writes it."""
    root = repo.resolve()
    path = (root / "good-versions.json").resolve()
    if not path.is_relative_to(root):
        raise GitSafetyError("good-versions.json escapes the workdir")
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, str] = {}
    for key, value in data.items():
        ver = str(value).strip()
        if is_version_token(ver):
            out[str(key)] = ver
    return out


def cache_fixed_versions(cache_dir: Path | None = None) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for rec in load_cache_records(cache_dir):
        pkg = str(rec.get("package") or "")
        if not pkg:
            continue
        bucket = out.setdefault(pkg, set())
        for finding in rec.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            for ver in finding.get("fixed_versions") or []:
                text = str(ver).strip()
                if is_version_token(text):
                    bucket.add(text)
    return out


def allowed_versions(repo: Path, cache_dir: Path | None = None) -> dict[str, set[str]]:
    """Union of cache fixed versions and good-versions.json."""
    allowed: dict[str, set[str]] = {}
    for pkg, vers in cache_fixed_versions(cache_dir).items():
        allowed.setdefault(pkg, set()).update(vers)
    for pkg, ver in load_good_versions(repo).items():
        allowed.setdefault(pkg, set()).add(ver)
    return allowed


def versions_for(allowed: dict[str, set[str]], package: str) -> set[str]:
    if package in allowed:
        return set(allowed[package])
    for key, vers in allowed.items():
        if key.lower() == package.lower():
            return set(vers)
    return set()


def good_version_for(good: dict[str, str], package: str) -> str | None:
    if package in good:
        return good[package]
    for key, ver in good.items():
        if key.lower() == package.lower():
            return ver
    return None


def choose_upgrade(
    package: str,
    current: str,
    allowed: dict[str, set[str]],
    good: dict[str, str],
    findings: list[dict[str, Any]],
    records: list[dict[str, Any]],
) -> tuple[str | None, str | None]:
    """Return (target, note): the allowed version with the best evidence.

    Order: fewest CVEs still open, then fewest unknown, then the good-versions
    pin, then the smallest jump. Never a downgrade. The note says when the
    good-versions pin was passed over because it leaves CVEs open.
    """
    pinned = good_version_for(good, package)
    now = version_key(package, current)

    def verdicts(version: str) -> list[dict[str, Any]]:
        return judge_all(findings, {package.lower(): version}, records)

    ranked = []
    for version in versions_for(allowed, package):
        key = version_key(package, version)
        if version == current or key is None or now is None or key <= now:
            continue
        counts = count_verdicts(verdicts(version))
        if counts[STILL_OPEN] == sum(counts.values()):
            continue  # nothing improves
        ranked.append(
            ((counts[STILL_OPEN], counts[UNKNOWN], version != pinned, key), version)
        )
    if not ranked:
        return None, None
    target = min(ranked)[1]
    note = None
    if pinned and pinned not in (target, current):
        left = [r["cve"] for r in verdicts(pinned) if r["verdict"] == STILL_OPEN]
        if left:
            note = f"good-versions.json suggests {pinned}, which leaves {', '.join(left)} open"
    return target, note
