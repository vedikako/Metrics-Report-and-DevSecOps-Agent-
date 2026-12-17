"""Upgrade: commit allowlisted manifest edits on secagent/<runid>.

Never pushes, merges, or cleans. good-versions.json is not edited.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from secagent.git_safety import GitSafetyError, assert_safe_repo, git_head, run_git
from secagent.tools.edits import apply_actions
from secagent.tools.versions import allowed_versions, is_version_token, versions_for

_BRANCH_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def branch_for(run_id: str) -> str:
    safe = _BRANCH_SAFE.sub("-", run_id or "run").strip("-") or "run"
    return f"secagent/{safe}"


def _require_grounded(repo: Path, actions: list[dict[str, Any]]) -> None:
    allowed = allowed_versions(repo)
    if not actions:
        raise GitSafetyError("upgrade requires a non-empty remediation plan")
    for action in actions:
        manifest = str(action.get("manifest") or "")
        package = str(action.get("package") or "")
        target = str(action.get("to") or "")
        if not is_version_token(target) or target not in versions_for(allowed, package):
            raise GitSafetyError(
                f"refusing ungrounded version {target!r} for {package or manifest}"
            )


def run(state: dict[str, Any], agent_input: dict[str, Any]) -> dict[str, Any]:
    repo = Path(agent_input.get("repo") or state.get("repo") or ".").resolve()
    # Refuse the monorepo and a dirty tree before any edit.
    repo = assert_safe_repo(repo)
    plan = state.get("plan") or {}
    actions = list(plan.get("actions") or []) if isinstance(plan, dict) else []
    _require_grounded(repo, actions)

    parent = git_head(repo)
    branch = branch_for(str(state.get("run_id") or "run"))
    run_git(["checkout", "-b", branch], cwd=repo)
    changed = apply_actions(repo, actions)
    if not changed:
        raise GitSafetyError("remediation plan produced no manifest edits")
    run_git(["add", "--", *changed], cwd=repo)
    run_git(["commit", "-m", "secagent: apply remediation plan"], cwd=repo)
    commit = git_head(repo)
    return {
        "upgrade": {
            "branch": branch,
            "commit": commit,
            "parent_sha": parent,
            "files": changed,
        }
    }
