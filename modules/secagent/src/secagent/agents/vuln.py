"""Vulnerability agent: cache (+ optional OSV). Findings never come from the LLM."""

from __future__ import annotations

from typing import Any

from secagent.policy import load_policy
from secagent.tools.vuln_cache import scan_components


def run(state: dict[str, Any], agent_input: dict[str, Any]) -> dict[str, Any]:
    sbom = state.get("sbom") or {}
    components = list(sbom.get("components") or [])
    if agent_input.get("components"):
        components = list(agent_input["components"])
    policy = load_policy()
    osv_enabled = bool(agent_input.get("osv_enabled", policy.get("osv_enabled", False)))
    result = scan_components(components, osv_enabled=osv_enabled)
    return {"vulnerabilities": result}
