"""Copy the sample project into runs/<id>/workdir and make an initial commit."""

from __future__ import annotations

import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from secagent.git_safety import run_git
from secagent.paths import find_repo_root


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]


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
        shutil.rmtree(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(sample_path, out)

    run_git(["init"], cwd=out)
    # Identity is local to this repo only (never --global).
    run_git(["-C", str(out), "config", "user.name", "secagent"])
    run_git(["-C", str(out), "config", "user.email", "secagent@localhost"])
    run_git(["-C", str(out), "add", "-A"])
    run_git(["-C", str(out), "commit", "-m", "initial sample snapshot"])
    return out
