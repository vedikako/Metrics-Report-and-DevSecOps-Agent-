"""Locate the monorepo root and package data directories."""

from __future__ import annotations

from pathlib import Path


def package_dir() -> Path:
    return Path(__file__).resolve().parent


def secagent_module_dir() -> Path:
    # .../modules/secagent/src/secagent -> .../modules/secagent
    return package_dir().parents[1]


def find_repo_root(start: Path | None = None) -> Path:
    """Walk upward until config/ and modules/secagent exist."""
    cur = (start or Path.cwd()).resolve()
    for candidate in [cur, *cur.parents]:
        if (candidate / "config").is_dir() and (candidate / "modules" / "secagent").is_dir():
            return candidate
    # Fall back: package lives under modules/secagent/src/secagent
    return secagent_module_dir().parent.parent


def vuln_cache_dir(repo_root: Path | None = None) -> Path:
    root = repo_root or find_repo_root()
    return root / "modules" / "secagent" / "data" / "vuln-cache"


def licenses_path(repo_root: Path | None = None) -> Path:
    root = repo_root or find_repo_root()
    return root / "modules" / "secagent" / "data" / "licenses.json"


def policy_path(repo_root: Path | None = None) -> Path:
    root = repo_root or find_repo_root()
    return root / "config" / "policy.json"


def llm_config_path(repo_root: Path | None = None) -> Path:
    root = repo_root or find_repo_root()
    return root / "config" / "llm.json"


def prompts_dir(repo_root: Path | None = None) -> Path:
    root = repo_root or find_repo_root()
    return root / "shared" / "prompts"


def is_monorepo_root(path: Path) -> bool:
    p = path.resolve()
    return (p / "modules" / "metrics").is_dir() or (p / "modules" / "secagent").is_dir()
