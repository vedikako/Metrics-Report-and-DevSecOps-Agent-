"""Git safety checks and helpers. Never uses shell=True."""

from __future__ import annotations

import subprocess
from pathlib import Path

from secagent.paths import is_monorepo_root


class GitSafetyError(RuntimeError):
    pass


_FORBIDDEN = {"push", "merge", "clean"}


def run_git(args: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    if any(arg in _FORBIDDEN for arg in args):
        raise GitSafetyError(f"refusing git {args[0] if args else ''}")
    if "--global" in args:
        raise GitSafetyError("refusing git config --global")
    cmd = ["git", *args]
    result = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    if check and result.returncode != 0:
        raise GitSafetyError(
            f"git {' '.join(args)} failed ({result.returncode}): {result.stderr.strip()}"
        )
    return result


def git_head(repo: Path) -> str:
    result = run_git(["rev-parse", "HEAD"], cwd=repo)
    return result.stdout.strip()


def git_toplevel(repo: Path) -> Path:
    result = run_git(["rev-parse", "--show-toplevel"], cwd=repo)
    return Path(result.stdout.strip()).resolve()


def git_is_clean(repo: Path) -> bool:
    result = run_git(["status", "--porcelain"], cwd=repo)
    return result.stdout.strip() == ""


def assert_safe_repo(target: Path) -> Path:
    """Refuse unless toplevel equals target, tree is clean, and not the monorepo."""
    target = target.resolve()
    if not target.is_dir():
        raise GitSafetyError(f"repo path is not a directory: {target}")
    if not (target / ".git").exists():
        # Still try rev-parse in case .git is a file (worktree)
        pass
    try:
        toplevel = git_toplevel(target)
    except GitSafetyError as exc:
        raise GitSafetyError(f"not a git repository: {target}") from exc

    if toplevel != target:
        raise GitSafetyError(
            f"git toplevel {toplevel} does not equal target {target}"
        )
    if is_monorepo_root(toplevel):
        raise GitSafetyError(
            "refusing to run against this monorepo; use secagent prepare to copy the sample"
        )
    if not git_is_clean(target):
        raise GitSafetyError(f"refusing dirty tree: {target}")
    return target
