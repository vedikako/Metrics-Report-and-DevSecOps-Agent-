"""Run state persisted as runs/<id>/state.json."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Keys agents may own. An agent may write only its own key.
AGENT_KEYS = {
    "sbom": "sbom",
    "vuln": "vulnerabilities",
    "license": "licenses",
    "remediate": "plan",
    "upgrade": "upgrade",
    "verify": "verify",
    "report": "report_path",
}

# Other keys an agent may write besides its own.
EXTRA_KEYS = {"report": {"ai_review"}}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def new_state(
    run_id: str,
    repo: str,
    mode: str,
    goal: str = (
        "Scan dependencies for known CVEs and license problems, fix the CVEs on a sandbox "
        "branch, verify the fix, then write a report."
    ),
) -> dict[str, Any]:
    return {
        "run_id": run_id,
        "repo": repo,
        "mode": mode,
        "goal": goal,
        "sbom": None,
        "vulnerabilities": None,
        "licenses": None,
        "plan": None,
        "upgrade": None,
        "verify": None,
        "report_path": None,
        "ai_review": [],
        "history": [],
        "degraded": False,
        "last_error": None,
        "step_count": 0,
        "router_failures": 0,
    }


def load_state(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def apply_agent_patch(
    state: dict[str, Any],
    agent: str,
    patch: dict[str, Any],
    reason: str,
    agent_input: dict[str, Any],
) -> dict[str, Any]:
    """Merge an agent patch. Reject writes to another agent's key."""
    own_key = AGENT_KEYS.get(agent)
    if own_key is None:
        raise ValueError(f"unknown agent key mapping for {agent!r}")

    for key in patch:
        if key in AGENT_KEYS.values() and key != own_key:
            raise ValueError(f"agent {agent!r} may not write key {key!r}")

    if own_key in patch:
        state[own_key] = patch[own_key]
    # Allow report agent to also set a markdown body under a non-owned helper... no.
    # Extra non-agent-key fields on the patch are ignored except own_key.
    for key, value in patch.items():
        if key == own_key:
            continue
        if key in AGENT_KEYS.values():
            raise ValueError(f"agent {agent!r} may not write key {key!r}")
        # Allow degraded / meta only via orchestrator, not agents.
        if key in EXTRA_KEYS.get(agent, set()):
            state[key] = value

    state["history"].append(
        {
            "ts": utc_now_iso(),
            "agent": agent,
            "reason": reason,
            "input": agent_input,
            "output": patch.get(own_key, patch),
        }
    )
    state["step_count"] = int(state.get("step_count", 0)) + 1
    state["last_error"] = None
    return state


def state_digest(state: dict[str, Any]) -> dict[str, Any]:
    """Compact digest for the router prompt."""
    sbom = state.get("sbom") or {}
    comps = sbom.get("components") if isinstance(sbom, dict) else None
    vulns = state.get("vulnerabilities") or {}
    findings = vulns.get("findings") if isinstance(vulns, dict) else None
    licenses = state.get("licenses") or {}
    verdicts = licenses.get("results") if isinstance(licenses, dict) else None
    return {
        "run_id": state.get("run_id"),
        "mode": state.get("mode"),
        "goal": state.get("goal"),
        "has_sbom": bool(comps),
        "component_count": len(comps or []),
        "finding_count": len(findings or []),
        "cves": [f.get("cve") for f in (findings or []) if isinstance(f, dict) and f.get("cve")],
        "license_denies": [
            r.get("name")
            for r in (verdicts or [])
            if isinstance(r, dict) and r.get("verdict") == "deny"
        ],
        "has_licenses": bool(verdicts),
        "has_plan": bool(isinstance(state.get("plan"), dict) and (state.get("plan") or {}).get("actions")),
        "has_upgrade": bool(isinstance(state.get("upgrade"), dict) and state.get("upgrade")),
        "has_verify": bool(isinstance(state.get("verify"), dict) and state.get("verify")),
        "rolled_back": (state.get("verify") or {}).get("rolled_back")
        if isinstance(state.get("verify"), dict)
        else None,
        "report_path": state.get("report_path"),
        "degraded": bool(state.get("degraded")),
        "step_count": state.get("step_count", 0),
        "history_agents": [h.get("agent") for h in state.get("history") or []],
    }
