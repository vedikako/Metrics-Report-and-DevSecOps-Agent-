"""Refuse monorepo and dirty trees."""

from __future__ import annotations

import os
import stat
import subprocess
import uuid
from pathlib import Path

import pytest

from secagent.git_safety import GitSafetyError, assert_safe_repo
from secagent.prepare import prepare, remove_tree_inside_runs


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


def test_prepare_replaces_readonly_workdir(sample_dir: Path, repo_root: Path) -> None:
    parent = repo_root / "runs" / f"pytest-ro-{uuid.uuid4().hex}"
    workdir = parent / "workdir"
    workdir.mkdir(parents=True)
    locked = workdir / "locked.txt"
    locked.write_text("readonly", encoding="utf-8")
    os.chmod(locked, stat.S_IREAD)
    assert not (locked.stat().st_mode & stat.S_IWRITE)
    try:
        result = prepare(sample=sample_dir, out=workdir, repo_root=repo_root)
        assert result == workdir.resolve()
        assert not locked.exists()
        assert (workdir / "requirements.txt").is_file()
        assert (workdir / ".git").exists()
    finally:
        if parent.exists():
            remove_tree_inside_runs(parent, repo_root)


def test_remove_tree_refuses_outside_runs(tmp_path: Path, repo_root: Path) -> None:
    outside = tmp_path / "not-runs"
    outside.mkdir()
    locked = outside / "locked.txt"
    locked.write_text("keep", encoding="utf-8")
    os.chmod(locked, stat.S_IREAD)
    try:
        with pytest.raises(PermissionError, match="runs"):
            remove_tree_inside_runs(outside, repo_root)
        assert locked.is_file()
        assert locked.read_text(encoding="utf-8") == "keep"
    finally:
        if locked.exists():
            os.chmod(locked, stat.S_IWRITE)
