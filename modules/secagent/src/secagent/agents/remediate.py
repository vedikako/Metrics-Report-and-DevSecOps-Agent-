"""Remediate: propose pin bumps using only cache and good-versions.json.

The model may phrase a rationale. It does not choose the version. A suggested
version that is not in the vulnerability cache or good-versions.json is
discarded and logged.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from secagent.llm import get_current_llm, load_prompt
from secagent.tools.evidence import breaking_risk
from secagent.tools.manifests import inventory_repo
from secagent.tools.versions import (
    allowed_versions,
    choose_upgrade,
    is_version_token,
    load_good_versions,
    versions_for,
)
from secagent.tools.vuln_cache import load_cache_records

logger = logging.getLogger(__name__)

_MANIFEST_ORDER = (
    "requirements.txt",
    "package.json",
    "openssl.version",
    "pom.xml",
)


def filter_suggestions(
    suggestions: list[Any],
    allowed: dict[str, set[str]],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Drop suggested versions that are not in the cache or good-versions.json."""
    kept: list[dict[str, Any]] = []
    discarded: list[str] = []
    for action in suggestions:
        if not isinstance(action, dict):
            continue
        to = str(action.get("to") or "").strip()
        package = str(action.get("package") or "")
        grounded = bool(to) and is_version_token(to) and to in versions_for(allowed, package)
        if not grounded:
            if to and to not in discarded:
                discarded.append(to)
                logger.warning(
                    "discarded version %s for %s: not in the vulnerability cache or good-versions.json",
                    to,
                    package or "?",
                )
            continue
        kept.append(action)
    return kept, discarded


def _sort_key(action: dict[str, Any]) -> tuple:
    manifest = str(action.get("manifest") or "")
    try:
        index = _MANIFEST_ORDER.index(manifest)
    except ValueError:
        index = len(_MANIFEST_ORDER)
    return (index, str(action.get("package") or ""))


def build_actions(
    components: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    repo: Path,
) -> list[dict[str, Any]]:
    allowed = allowed_versions(repo)
    good = load_good_versions(repo)
    records = load_cache_records()
    actions: list[dict[str, Any]] = []
    seen: set[str] = set()
    for comp in components:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name") or "")
        manifest = str(comp.get("manifest") or "")
        current = str(comp.get("version") or "")
        if not name or not manifest or name in seen:
            continue
        if manifest not in _MANIFEST_ORDER:
            continue
        matched = []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            if finding.get("name") != name or not finding.get("cve"):
                continue
            found_ver = finding.get("version")
            if found_ver and str(found_ver) != current:
                continue
            matched.append(finding)
        if not matched:
            continue
        target, note = choose_upgrade(name, current, allowed, good, matched, records)
        if not target or target == current or target not in versions_for(allowed, name):
            if target and target not in versions_for(allowed, name):
                logger.warning(
                    "discarded version %s for %s: not in the vulnerability cache or good-versions.json",
                    target,
                    name,
                )
            continue
        cves: list[str] = []
        for finding in matched:
            cve = str(finding["cve"])
            if cve not in cves:
                cves.append(cve)
        seen.add(name)
        action = {
            "manifest": manifest,
            "package": name,
            "from": current,
            "to": target,
            "cves": cves,
            "breaking_risk": breaking_risk(name, current, target),
        }
        if note:
            action["note"] = note
        actions.append(action)
    actions.sort(key=_sort_key)
    return actions


def _phrase_rationale(actions: list[dict[str, Any]]) -> tuple[str, list[Any]]:
    """Ask the model for wording only. Ignore this when a router script is loaded."""
    llm = get_current_llm()
    if llm is None or not llm.can_answer("remediate"):
        return "", []
    provider = str(llm.config.get("provider") or "").lower()
    if provider not in {"mock", "secagent_mock", "openai_compat", "openai"}:
        return "", []
    try:
        system = load_prompt("remediate", llm.repo_root)
    except OSError:
        return "", []
    summary = [{"package": a["package"], "cves": a["cves"]} for a in actions]
    user = (
        "Phrase a short rationale for these package upgrades. "
        "Do not include version numbers or shell commands. "
        'Reply with JSON {"rationale": "..."}.\n'
        + json.dumps(summary)
    )
    data, _err = llm.complete_json(system, user, schema_hint={"rationale": None})
    if not data:
        return "", []
    rationale = data.get("rationale")
    extra = data.get("actions") if isinstance(data.get("actions"), list) else []
    if not isinstance(rationale, str):
        rationale = ""
    return rationale, extra


def run(state: dict[str, Any], agent_input: dict[str, Any]) -> dict[str, Any]:
    repo = Path(agent_input.get("repo") or state.get("repo") or ".").resolve()
    sbom = state.get("sbom") or {}
    components = list(sbom.get("components") or []) if isinstance(sbom, dict) else []
    if not components:
        components = inventory_repo(repo)
    vulns = state.get("vulnerabilities") or {}
    findings = list(vulns.get("findings") or []) if isinstance(vulns, dict) else []
    allowed = allowed_versions(repo)
    actions = build_actions(components, findings, repo)

    suggested: list[Any] = []
    raw_suggested = agent_input.get("suggested_actions")
    if isinstance(raw_suggested, list):
        suggested.extend(raw_suggested)
    rationale, extra = _phrase_rationale(actions)
    suggested.extend(extra)
    if suggested:
        # Log and drop model versions. Tool actions stay; the model never supplies a pin.
        filter_suggestions(suggested, allowed)

    grounded: list[dict[str, Any]] = []
    for action in actions:
        if action["to"] not in versions_for(allowed, action["package"]):
            logger.warning(
                "discarded version %s for %s: not in the vulnerability cache or good-versions.json",
                action["to"],
                action["package"],
            )
            continue
        grounded.append(action)

    plan: dict[str, Any] = {"actions": grounded}
    if rationale:
        plan["rationale"] = rationale
    return {"plan": plan}
