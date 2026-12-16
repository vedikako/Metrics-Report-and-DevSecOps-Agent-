"""Refuse monorepo and dirty trees."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from secagent.git_safety import GitSafetyError, assert_safe_repo
from secagent.prepare import prepare


def test_refuse_monorepo(repo_root: Path) -> None:
    with pytest.raises(GitSafetyError, match="monorepo"):
        assert_safe_repo(repo_root)


def test_refuse_dirty_tree(tmp_path: Path, sample_dir: Path, repo_root: Path) -> None:
    workdir = prepare(sample=sample_dir, out=tmp_path / "workdir", repo_root=repo_root)
    dirty = workdir / "dirt.txt"
    dirty.write_text("x", encoding="utf-8")
    with pytest.raises(GitSafetyError, match="dirty"):
        assert_safe_repo(workdir)


def test_prepare_sets_local_identity_only(
    tmp_path: Path, sample_dir: Path, repo_root: Path
) -> None:
    before = subprocess.run(
        ["git", "config", "--global", "--get", "user.name"],
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    workdir = prepare(sample=sample_dir, out=tmp_path / "workdir", repo_root=repo_root)
    local_name = subprocess.run(
        ["git", "-C", str(workdir), "config", "--local", "--get", "user.name"],
        capture_output=True,
        text=True,
        shell=False,
        check=True,
    )
    assert local_name.stdout.strip() == "secagent"
    after = subprocess.run(
        ["git", "config", "--global", "--get", "user.name"],
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    assert before.stdout == after.stdout
    assert before.returncode == after.returncode
