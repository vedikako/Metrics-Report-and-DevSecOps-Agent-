"""Per-CVE verdicts for a version change. No model is involved.

FIXED       a source names a fixed version and the new pin is at or past it
STILL_OPEN  a source shows the new pin is still affected
UNKNOWN     the sources do not settle it

Missing data is never treated as safe.
"""

from __future__ import annotations

import re
from typing import Any

from secagent.tools.vuln_cache import match_component

FIXED = "FIXED"
STILL_OPEN = "STILL_OPEN"
UNKNOWN = "UNKNOWN"
VERDICTS = (FIXED, STILL_OPEN, UNKNOWN)

_VERSION = re.compile(r"^v?(\d+(?:\.\d+)*)([a-z]{0,2})$")


def _is_openssl(package: str) -> bool:
    return package.lower() == "openssl"


def version_key(package: str, version: str) -> tuple | None:
    """Sortable key, or None when the version cannot be ordered safely.

    Letter suffixes are patch releases only for OpenSSL (1.0.1f < 1.0.1g).
    Elsewhere they mean pre-releases or vendor builds, so they are not ordered.
    """
    match = _VERSION.fullmatch(str(version).strip())
    if not match:
        return None
    numbers, letters = match.groups()
    if letters and not _is_openssl(package):
        return None
    parts = [int(n) for n in numbers.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return (tuple(parts), len(letters), letters)


def _source(finding: dict[str, Any]) -> str:
    if finding.get("source") == "osv":
        return "OSV"
    date = finding.get("retrieval_date")
    return f"cache, {date}" if date else "cache"


def judge(
    finding: dict[str, Any],
    target: str,
    target_record: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Return (verdict, evidence) for one finding if the package is pinned to target."""
    package = str(finding.get("name") or "")
    cve = str(finding.get("cve") or "")
    source = _source(finding)
    if not target:
        return UNKNOWN, "the package is no longer pinned, so its version is not known"
    if target == str(finding.get("version") or ""):
        return STILL_OPEN, f"still pinned to the affected version {target}"
    if target_record is not None:
        listed = {
            str(f.get("cve")) for f in target_record.get("findings") or [] if isinstance(f, dict)
        }
        if cve in listed:
            return STILL_OPEN, f"the cache lists this CVE for {target}"

    fixed = [str(v) for v in finding.get("fixed_versions") or [] if v]
    if not fixed:
        return UNKNOWN, f"no fixed version is recorded ({source})"
    target_key = version_key(package, target)
    keys = [version_key(package, v) for v in fixed]
    if target in fixed:
        return FIXED, f"{target} is a recorded fixed version ({source})"
    if target_key is None or any(k is None for k in keys):
        return UNKNOWN, f"cannot order {target} against {', '.join(fixed)} ({source})"
    ordered = sorted(zip(keys, fixed))
    if target_key >= ordered[-1][0]:
        return FIXED, f"fixed in {ordered[-1][1]}, and {target} is at or past it ({source})"
    if target_key < ordered[0][0]:
        return STILL_OPEN, f"first fixed in {ordered[0][1]}, and {target} is older ({source})"
    # Fixes on several release lines: being past one does not prove the others.
    return UNKNOWN, f"{target} falls between fixes {', '.join(v for _, v in ordered)} ({source})"


def judge_all(
    findings: list[dict[str, Any]],
    pins: dict[str, str],
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """One row per (package, CVE). pins maps lower-case package name to the new version."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        if not isinstance(finding, dict) or not finding.get("cve"):
            continue
        package = str(finding.get("name") or "")
        key = (package.lower(), str(finding["cve"]))
        if key in seen:
            continue
        seen.add(key)
        target = str(pins.get(package.lower()) or "")
        record = match_component({"name": package, "version": target}, records) if target else None
        verdict, evidence = judge(finding, target, record)
        rows.append(
            {
                "cve": str(finding["cve"]),
                "package": package,
                "from": str(finding.get("version") or ""),
                "to": target,
                "verdict": verdict,
                "evidence": evidence,
            }
        )
    return rows


def count_verdicts(rows: list[dict[str, Any]]) -> dict[str, int]:
    counts = dict.fromkeys(VERDICTS, 0)
    for row in rows:
        if row.get("verdict") in counts:
            counts[row["verdict"]] += 1
    return counts


def breaking_risk(package: str, before: str, after: str) -> str:
    """likely, possible, low, or unknown, judged from the version numbers only."""
    old, new = version_key(package, before), version_key(package, after)
    if old is None or new is None:
        return "unknown"
    a, b = (old[0] + (0, 0))[:3], (new[0] + (0, 0))[:3]
    if a[0] != b[0]:
        return "likely"
    if a[1] != b[1]:
        # 0.x releases, and OpenSSL before 3.0, may break APIs in the second number.
        return "likely" if a[0] == 0 or (_is_openssl(package) and a[0] < 3) else "possible"
    return "low"
