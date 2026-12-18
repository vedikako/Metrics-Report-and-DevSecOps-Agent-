"""Deterministic policy checks for router decisions."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from secagent.paths import policy_path


def load_policy(repo_root: Path | None = None) -> dict[str, Any]:
    path = policy_path(repo_root)
    if not path.is_file():
        return {
            "license_deny": ["GPL-2.0", "GPL-3.0", "AGPL-3.0", "SSPL-1.0"],
            "approval_mode": "auto",
            "manifest_allowlist": [
                "requirements.txt",
                "package.json",
                "openssl.version",
                "pom.xml",
            ],
            "osv_enabled": False,
            "max_steps": 12,
        }
    return json.loads(path.read_text(encoding="utf-8"))


def has_sbom(state: dict[str, Any]) -> bool:
    sbom = state.get("sbom")
    return isinstance(sbom, dict) and bool(sbom.get("components"))


def has_reportable(state: dict[str, Any]) -> bool:
    if has_sbom(state):
        return True
    vulns = state.get("vulnerabilities")
    if isinstance(vulns, dict) and vulns.get("findings"):
        return True
    licenses = state.get("licenses")
    if isinstance(licenses, dict) and licenses.get("results"):
        return True
    return False


# Prompt-mode y/n is implemented. Set False only if this phase cuts it.
PROMPT_MODE_ENABLED = True


def prompt_treated_as_auto(state: dict[str, Any]) -> bool:
    mode = str(state.get("mode") or "").lower()
    return mode == "prompt" and not PROMPT_MODE_ENABLED


def _approval_error(state: dict[str, Any]) -> str | None:
    """auto and ci skip the question. prompt asks y/n before upgrade edits."""
    mode = str(state.get("mode") or "auto").lower()
    if mode in ("auto", "ci"):
        return None
    if mode != "prompt":
        return f"upgrade approval mode {mode!r} is not supported"
    if not PROMPT_MODE_ENABLED:
        return None
    if state.get("approved") is True:
        return None
    if state.get("approved") is False:
        return "upgrade requires approval"
    actions = (state.get("plan") or {}).get("actions") or []
    print("Proposed remediation plan:", flush=True)
    for action in actions:
        print(
            f"  {action.get('manifest')}: {action.get('package')} "
            f"{action.get('from')} -> {action.get('to')} "
            f"(breaking change risk: {action.get('breaking_risk') or 'unknown'})",
            flush=True,
        )
    print("Apply these edits on a sandbox branch? [y/n]", flush=True)
    try:
        answer = input().strip().lower()
    except EOFError:
        answer = "n"
    if answer in ("y", "yes"):
        state["approved"] = True
        return None
    state["approved"] = False
    return "upgrade requires approval"


def check_call(agent: str, state: dict[str, Any]) -> str | None:
    """Return an error message if the call is blocked, else None."""
    if agent in ("vuln", "license") and not has_sbom(state):
        return f"{agent} requires an SBOM; call sbom first"
    if agent == "remediate":
        vulns = state.get("vulnerabilities")
        if not isinstance(vulns, dict) or not vulns.get("findings"):
            return "remediate requires vulnerability findings"
    if agent == "upgrade":
        plan = state.get("plan")
        if not isinstance(plan, dict) or not plan.get("actions"):
            return "upgrade requires a non-empty remediation plan"
        approval = _approval_error(state)
        if approval:
            return approval
    if agent == "verify":
        if not state.get("upgrade"):
            return "verify requires an upgrade result"
    if agent == "report" and not has_reportable(state):
        return "report needs something to report (sbom, findings, or licenses)"
    return None
