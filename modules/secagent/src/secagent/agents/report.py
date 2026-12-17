"""Report agent: write report.md grounded only in state.json facts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from secagent.policy import prompt_treated_as_auto

CACHE_RESCAN_SENTENCE = (
    "Verification re-scanned the updated manifest pins against the local "
    "vulnerability cache. It did not rebuild the project, install dependencies, "
    "or compile OpenSSL."
)


def _add_cve(cves: set[str], value: Any) -> None:
    if isinstance(value, str) and value:
        cves.add(value)
    elif isinstance(value, dict) and value.get("cve"):
        cves.add(str(value["cve"]))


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
    plan = state.get("plan") if isinstance(state.get("plan"), dict) else {}
    for action in (plan or {}).get("actions") or []:
        if not isinstance(action, dict):
            continue
        if action.get("from"):
            versions.add(str(action["from"]))
        if action.get("to"):
            versions.add(str(action["to"]))
        for cve in action.get("cves") or []:
            _add_cve(cves, cve)
    verify = state.get("verify") if isinstance(state.get("verify"), dict) else {}
    for cve in (verify or {}).get("remaining_cves") or []:
        _add_cve(cves, cve)
        if isinstance(cve, dict) and cve.get("version"):
            versions.add(str(cve["version"]))
    return cves, versions


def _safe_filename(value: Any) -> str | None:
    text = str(value or "")
    if not text or text != Path(text).name or text == "good-versions.json":
        return None
    if ".." in text:
        return None
    return text


def _remediation_lines(
    state: dict[str, Any],
    allowed_cves: set[str],
    allowed_versions: set[str],
) -> list[str]:
    upgrade = state.get("upgrade") if isinstance(state.get("upgrade"), dict) else None
    verify = state.get("verify") if isinstance(state.get("verify"), dict) else None
    plan = state.get("plan") if isinstance(state.get("plan"), dict) else None
    if not upgrade and not verify:
        return []
    lines: list[str] = ["## Remediation", ""]
    if upgrade and upgrade.get("branch"):
        lines.append(f"- branch: `{upgrade.get('branch')}`")
    files = []
    if upgrade:
        for name in upgrade.get("files") or []:
            safe = _safe_filename(name)
            if safe:
                files.append(safe)
    if files:
        lines.append("- files changed: " + ", ".join(f"`{name}`" for name in files))
    actions = (plan or {}).get("actions") or []
    for action in actions:
        if not isinstance(action, dict):
            continue
        before = str(action.get("from") or "")
        after = str(action.get("to") or "")
        if before not in allowed_versions or after not in allowed_versions:
            continue
        lines.append(f"- `{action.get('package')}`: `{before}` -> `{after}`")
    remaining: list[str] = []
    for item in (verify or {}).get("remaining_cves") or []:
        cve = item.get("cve") if isinstance(item, dict) else str(item)
        if cve in allowed_cves and cve not in remaining:
            remaining.append(str(cve))
    if remaining:
        lines.append("- remaining CVEs: " + ", ".join(remaining))
    else:
        lines.append("- remaining CVEs: none")
    rolled = bool((verify or {}).get("rolled_back"))
    lines.append(f"- rolled back: {str(rolled).lower()}")
    lines.append("- a human must review and merge")
    if verify and verify.get("verification"):
        lines.append(f"- verification: `{verify.get('verification')}`")
    lines.append("")
    return lines


def render_report(state: dict[str, Any]) -> str:
    allowed_cves, allowed_versions = _cves_and_versions_in_state(state)
    lines: list[str] = [CACHE_RESCAN_SENTENCE, ""]
    if prompt_treated_as_auto(state):
        lines.append("Prompt mode was cut; this run was treated as auto.")
        lines.append("")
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

    lines.extend(_remediation_lines(state, allowed_cves, allowed_versions))

    return "\n".join(lines).rstrip() + "\n"


def run(state: dict[str, Any], agent_input: dict[str, Any]) -> dict[str, Any]:
    run_dir = Path(agent_input.get("run_dir") or Path(state.get("repo", ".")).parent)
    report_path = Path(agent_input.get("report_path") or (run_dir / "report.md"))
    body = render_report(state)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(body, encoding="utf-8")
    return {"report_path": str(report_path)}
