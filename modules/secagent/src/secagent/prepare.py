"""Copy the sample project into runs/<id>/workdir and make an initial commit."""

from __future__ import annotations

import os
import shutil
import stat
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from secagent.git_safety import run_git
from secagent.paths import find_repo_root


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]


def _clear_readonly_and_retry(func, path, _exc) -> None:
    """Windows leaves .git objects read-only; clear that bit and retry the delete."""
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _inside_runs(path: Path, repo_root: Path) -> bool:
    runs = (repo_root.resolve() / "runs").resolve()
    target = path.resolve()
    if target == runs:
        return False
    return target.is_relative_to(runs)


def remove_tree_inside_runs(path: Path, repo_root: Path) -> None:
    """Delete path only when it is inside <repo>/runs/."""
    target = path.resolve()
    if not _inside_runs(target, repo_root):
        runs = (repo_root.resolve() / "runs").resolve()
        raise PermissionError(f"refusing to delete {target}; not inside {runs}")
    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=_clear_readonly_and_retry)
    else:
        shutil.rmtree(target, onerror=_clear_readonly_and_retry)


def prepare(
    sample: Path | None = None,
    out: Path | None = None,
    repo_root: Path | None = None,
) -> Path:
    root = repo_root or find_repo_root()
    sample_path = (sample or (root / "samples" / "vulnerable-app")).resolve()
    if not sample_path.is_dir():
        raise FileNotFoundError(f"sample not found: {sample_path}")

    if out is None:
        run_id = new_run_id()
        out = root / "runs" / run_id / "workdir"
    else:
        out = out.resolve()

    if out.exists():
        remove_tree_inside_runs(out, root)
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(sample_path, out)

    run_git(["init"], cwd=out)
    # Identity is local to this repo only (never --global).
    run_git(["-C", str(out), "config", "user.name", "secagent"])
    run_git(["-C", str(out), "config", "user.email", "secagent@localhost"])
    # Local only. Keeps manifest diffs to the pin change on Windows.
    run_git(["-C", str(out), "config", "core.autocrlf", "false"])
    run_git(["-C", str(out), "add", "-A"])
    run_git(["-C", str(out), "commit", "-m", "initial sample snapshot"])
    return out
