"""Verify: run the project test command, re-scan pins, roll back on failure.

verification is always cache-rescan. This step does not install packages or
compile anything. The test command comes from secagent-test.txt or the default
parse, never from model output.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from secagent.git_safety import GitSafetyError, git_toplevel, run_git
from secagent.paths import is_monorepo_root
from secagent.tools.manifests import inventory_repo
from secagent.tools.project_test import run_project_tests
from secagent.tools.vuln_cache import lookup_cache

logger = logging.getLogger(__name__)

_SHA = re.compile(r"^[0-9a-fA-F]{7,64}$")


def _assert_workdir(repo: Path) -> Path:
    repo = repo.resolve()
    try:
        toplevel = git_toplevel(repo)
    except GitSafetyError as exc:
        raise GitSafetyError(f"not a git repository: {repo}") from exc
    if toplevel != repo:
        raise GitSafetyError(f"git toplevel {toplevel} does not equal target {repo}")
    if is_monorepo_root(repo):
        raise GitSafetyError(
            "refusing to run against this monorepo; use secagent prepare to copy the sample"
        )
    return repo


def _remaining_cves(repo: Path) -> list[str]:
    findings = lookup_cache(inventory_repo(repo))
    remaining: list[str] = []
    for finding in findings:
        cve = finding.get("cve")
        if cve and cve not in remaining:
            remaining.append(str(cve))
    return remaining


def run(state: dict[str, Any], agent_input: dict[str, Any]) -> dict[str, Any]:
    repo = _assert_workdir(Path(agent_input.get("repo") or state.get("repo") or "."))
    upgrade = state.get("upgrade") if isinstance(state.get("upgrade"), dict) else {}
    parent = str((upgrade or {}).get("parent_sha") or "")
    if not _SHA.fullmatch(parent):
        raise GitSafetyError("verify requires the upgrade parent SHA")

    ancestor = run_git(
        ["merge-base", "--is-ancestor", parent, "HEAD"],
        cwd=repo,
        check=False,
    )
    if ancestor.returncode != 0:
        raise GitSafetyError("recorded parent SHA is not an ancestor of HEAD")

    tests_passed, _code = run_project_tests(repo)
    if not tests_passed:
        logger.warning("project test command failed; cache re-scan still runs")
    remaining = _remaining_cves(repo)
    rolled_back = False
    if (not tests_passed) or remaining:
        run_git(["reset", "--hard", parent], cwd=repo)
        rolled_back = True
    return {
        "verify": {
            "tests_passed": tests_passed,
            "remaining_cves": remaining,
            "rolled_back": rolled_back,
            "verification": "cache-rescan",
        }
    }
