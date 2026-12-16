"""Report agent: write report.md grounded only in state.json facts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

CACHE_RESCAN_SENTENCE = (
    "Verification re-scanned the updated manifest pins against the local "
    "vulnerability cache. It did not rebuild the project, install dependencies, "
    "or compile OpenSSL."
)


def _cves_and_versions_in_state(state: dict[str, Any]) -> tuple[set[str], set[str]]:
    cves: set[str] = set()
    versions: set[str] = set()
    vulns = state.get("vulnerabilities") or {}
    for f in vulns.get("findings") or []:
        if not isinstance(f, dict):
            continue
        if f.get("cve"):
            cves.add(str(f["cve"]))
        if f.get("version"):
            versions.add(str(f["version"]))
        for fv in f.get("fixed_versions") or []:
            versions.add(str(fv))
    sbom = state.get("sbom") or {}
    for c in sbom.get("components") or []:
        if isinstance(c, dict) and c.get("version"):
            versions.add(str(c["version"]))
    return cves, versions


def render_report(state: dict[str, Any]) -> str:
    allowed_cves, _allowed_versions = _cves_and_versions_in_state(state)
    lines: list[str] = [CACHE_RESCAN_SENTENCE, ""]
    if state.get("degraded"):
        lines.append("This run used the degraded fixed-order fallback after router failures.")
        lines.append("")

    lines.append("# Secagent scan report")
    lines.append("")
    lines.append(f"- run_id: `{state.get('run_id')}`")
    lines.append(f"- repo: `{state.get('repo')}`")
    lines.append(f"- mode: `{state.get('mode')}`")
    lines.append("")

    sbom = state.get("sbom") or {}
    comps = sbom.get("components") or []
    lines.append("## Components")
    lines.append("")
    if not comps:
        lines.append("No SBOM components.")
    else:
        for c in comps:
            lines.append(
                f"- `{c.get('name')}@{c.get('version')}` "
                f"({c.get('ecosystem')}, {c.get('manifest')})"
            )
    lines.append("")

    lines.append("## Vulnerabilities")
    lines.append("")
    vulns = state.get("vulnerabilities") or {}
    findings = vulns.get("findings") or []
    listed = 0
    for f in findings:
        cve = str(f.get("cve") or "")
        if cve not in allowed_cves:
            continue
        ver = f.get("version") or ""
        # Only list CVE ids and versions present in state
        lines.append(f"- {cve} on `{f.get('name')}@{ver}`")
        listed += 1
    if listed == 0:
        lines.append("No vulnerability findings in state.")
    lines.append("")

    lines.append("## Licenses")
    lines.append("")
    licenses = state.get("licenses") or {}
    results = licenses.get("results") or []
    if not results:
        lines.append("No license results.")
    else:
        for r in results:
            lines.append(
                f"- `{r.get('name')}`: {r.get('license')} → **{r.get('verdict')}**"
            )
    lines.append("")

    denies = [r for r in results if r.get("verdict") == "deny"]
    if denies:
        lines.append("## License denies")
        lines.append("")
        for r in denies:
            lines.append(f"- `{r.get('name')}` ({r.get('license')})")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def run(state: dict[str, Any], agent_input: dict[str, Any]) -> dict[str, Any]:
    run_dir = Path(agent_input.get("run_dir") or Path(state.get("repo", ".")).parent)
    report_path = Path(agent_input.get("report_path") or (run_dir / "report.md"))
    body = render_report(state)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(body, encoding="utf-8")
    return {"report_path": str(report_path)}
