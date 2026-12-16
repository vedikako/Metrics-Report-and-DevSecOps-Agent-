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
    if agent == "verify":
        if not state.get("upgrade"):
            return "verify requires an upgrade result"
    if agent == "report" and not has_reportable(state):
        return "report needs something to report (sbom, findings, or licenses)"
    return None
