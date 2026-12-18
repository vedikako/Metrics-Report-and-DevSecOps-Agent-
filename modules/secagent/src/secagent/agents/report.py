"""Report agent: write report.md grounded only in state.json facts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from secagent.llm import get_current_llm, load_prompt
from secagent.policy import prompt_treated_as_auto
from secagent.tools.claims import check_claims, clean_text
from secagent.tools.evidence import FIXED, STILL_OPEN, UNKNOWN, count_verdicts

CACHE_RESCAN_SENTENCE = (
    "Verification re-scanned the updated manifest pins against the local "
    "vulnerability cache. It did not rebuild the project, install dependencies, "
    "or compile OpenSSL."
)

ROLLBACK_TESTS_FAILED = (
    "The change was rolled back because tests failed. "
    "The original versions are restored and the vulnerabilities listed above are still present. "
    "No branch needs merging."
)

ROLLBACK_CVES_REMAINED = (
    "The change was rolled back because CVEs remained. "
    "The original versions are restored and the vulnerabilities listed above are still present. "
    "No branch needs merging."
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


def _cve_ids(items: Any, allowed_cves: set[str]) -> list[str]:
    found: list[str] = []
    for item in items or []:
        cve = item.get("cve") if isinstance(item, dict) else str(item)
        cve = str(cve or "")
        if cve in allowed_cves and cve not in found:
            found.append(cve)
    return found


def _verdict_rows(state: dict[str, Any]) -> list[dict[str, Any]]:
    verify = state.get("verify") if isinstance(state.get("verify"), dict) else {}
    return [r for r in (verify or {}).get("verdicts") or [] if isinstance(r, dict)]


def _was_rolled_back(state: dict[str, Any]) -> bool:
    verify = state.get("verify") if isinstance(state.get("verify"), dict) else {}
    return bool((verify or {}).get("rolled_back"))


def _rows_in_force(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Verdicts for the tree as it is now. A rollback restores every original CVE."""
    rows = _verdict_rows(state)
    if _was_rolled_back(state):
        return [{**r, "verdict": STILL_OPEN} for r in rows]
    return rows


def _ask_for_summary(state: dict[str, Any]) -> str:
    """Optional model summary. Never asked for when a script has no reply for it."""
    llm = get_current_llm()
    rows = _rows_in_force(state)
    if llm is None or not rows or not llm.can_answer("report"):
        return ""
    packages: dict[str, dict[str, Any]] = {}
    for row in rows:
        packages.setdefault(row["package"], {"from": row["from"], "to": row["to"], "rows": []})[
            "rows"
        ].append(row)
    facts = {
        "rolled_back": _was_rolled_back(state),
        "totals": count_verdicts(rows),
        "packages": {
            name: {"from": p["from"], "to": p["to"], **count_verdicts(p["rows"])}
            for name, p in packages.items()
        },
    }
    try:
        system = load_prompt("report", llm.repo_root)
    except OSError:
        return ""
    data, _err = llm.complete_json(system, json.dumps(facts, indent=2), {"summary": None})
    summary = (data or {}).get("summary")
    return summary if isinstance(summary, str) else ""


def review_ai_text(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Every piece of model wording in this run, with the reasons to block it, if any."""
    plan = state.get("plan") if isinstance(state.get("plan"), dict) else {}
    cves, versions = _cves_and_versions_in_state(state)
    review = []
    for source, raw in (
        ("fix rationale", (plan or {}).get("rationale")),
        ("run summary", _ask_for_summary(state)),
    ):
        text = clean_text(raw)
        if text:
            problems = check_claims(text, _rows_in_force(state), cves, versions)
            review.append(
                {"source": source, "text": text, "accepted": not problems, "problems": problems}
            )
    return review


def _proof_lines(state: dict[str, Any]) -> list[str]:
    rows = _verdict_rows(state)
    if not rows:
        return []
    lines = ["## Proof for each CVE", ""]
    if _was_rolled_back(state):
        lines += ["These verdicts describe the proposed change, which was rolled back.", ""]
    lines += [
        "**FIXED** is backed by a recorded fixed version. **STILL_OPEN** is known to be affected. "
        "**UNKNOWN** means the data does not settle it, so treat it as not fixed.",
        "",
        "| CVE | Package | Change | Verdict | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    order = {STILL_OPEN: 0, UNKNOWN: 1, FIXED: 2}
    for r in sorted(rows, key=lambda r: order.get(r.get("verdict"), 0)):
        lines.append(
            f"| {r['cve']} | {r['package']} | {r['from']} -> {r['to'] or '?'} "
            f"| **{r['verdict']}** | {r['evidence']} |"
        )
    lines.append("")
    return lines


def _ai_lines(state: dict[str, Any]) -> list[str]:
    review = [r for r in state.get("ai_review") or [] if isinstance(r, dict)]
    if not review:
        return []
    lines = ["## AI text, checked against the evidence", ""]
    for item in review:
        if item.get("accepted"):
            lines += [f"**Passed** ({item['source']}): nothing in it contradicts the evidence.", ""]
            lines += [f"> {item['text']}", ""]
        else:
            lines += [f"**Blocked** ({item['source']}). The text is left out because it:", ""]
            lines += [f"- {p}" for p in item.get("problems") or []] + [""]
    return lines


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
        risk = action.get("breaking_risk")
        lines.append(
            f"- `{action.get('package')}`: `{before}` -> `{after}`"
            + (f" (breaking change risk: {risk})" if risk else "")
        )
        if action.get("note"):
            lines.append(f"- why not the suggested version: {action['note']}")
    rolled = bool(verify and verify.get("rolled_back"))
    if rolled:
        still = _cve_ids((state.get("vulnerabilities") or {}).get("findings"), allowed_cves)
        if not still:
            still = _cve_ids((verify or {}).get("remaining_cves"), allowed_cves)
        if still:
            lines.append("- remaining CVEs: " + ", ".join(still))
        lines.append("- rolled back: true")
        if (verify or {}).get("tests_passed") is False:
            lines.append(ROLLBACK_TESTS_FAILED)
        else:
            lines.append(ROLLBACK_CVES_REMAINED)
    else:
        remaining = _cve_ids((verify or {}).get("remaining_cves"), allowed_cves) if verify else []
        success = bool(verify) and verify.get("tests_passed") is True and not remaining
        if success:
            counts = count_verdicts(_verdict_rows(state))
            if not sum(counts.values()):
                lines.append("- remaining CVEs: not proven, no per-CVE evidence was recorded")
            elif counts[UNKNOWN]:
                lines.append(
                    f"- remaining CVEs: {counts[FIXED]} proven fixed, "
                    f"{counts[UNKNOWN]} unknown (not proven fixed)"
                )
            else:
                lines.append("- remaining CVEs: none")
            unscanned = (verify or {}).get("unscanned_versions") or []
            if unscanned:
                lines.append(
                    "- not checked for newer CVEs (no cache entry): "
                    + ", ".join(f"`{item}`" for item in unscanned)
                )
            lines.append("- rolled back: false")
            lines.append("- a human must review and merge")
        elif verify:
            if remaining:
                lines.append("- remaining CVEs: " + ", ".join(remaining))
            lines.append("- rolled back: false")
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
    lines.extend(_proof_lines(state))
    lines.extend(_ai_lines(state))

    return "\n".join(lines).rstrip() + "\n"


def run(state: dict[str, Any], agent_input: dict[str, Any]) -> dict[str, Any]:
    run_dir = Path(agent_input.get("run_dir") or Path(state.get("repo", ".")).parent)
    report_path = Path(agent_input.get("report_path") or (run_dir / "report.md"))
    review = review_ai_text(state)
    body = render_report({**state, "ai_review": review})
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(body, encoding="utf-8")
    return {"report_path": str(report_path), "ai_review": review}
