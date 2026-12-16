"""License agent: apply config/policy.json deny list."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from secagent.paths import find_repo_root, licenses_path
from secagent.policy import load_policy


def _license_table(repo_root: Path | None = None) -> dict[str, str]:
    path = licenses_path(repo_root)
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def classify(license_id: str | None, deny: list[str]) -> str:
    if not license_id or license_id.lower() in ("unknown", "none", ""):
        return "unknown"
    if license_id in deny:
        return "deny"
    return "allow"


def run(state: dict[str, Any], agent_input: dict[str, Any]) -> dict[str, Any]:
    sbom = state.get("sbom") or {}
    components = list(sbom.get("components") or [])
    policy = load_policy()
    deny = list(policy.get("license_deny") or [])
    table = _license_table(find_repo_root())
    results = []
    for comp in components:
        name = comp.get("name") or ""
        lic = table.get(name)
        if lic is None:
            lic = "unknown"
        verdict = classify(lic, deny)
        results.append({"name": name, "license": lic, "verdict": verdict})
    return {"licenses": {"results": results}}
