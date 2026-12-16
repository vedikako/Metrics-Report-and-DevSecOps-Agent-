from __future__ import annotations

import json
from pathlib import Path

import pytest

from secagent.paths import find_repo_root
from secagent.prepare import prepare


@pytest.fixture
def repo_root() -> Path:
    return find_repo_root()


@pytest.fixture
def fixtures_dir() -> Path:
    return Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def sample_dir(repo_root: Path) -> Path:
    return repo_root / "samples" / "vulnerable-app"


@pytest.fixture
def prepared_workdir(tmp_path: Path, sample_dir: Path, repo_root: Path) -> Path:
    out = tmp_path / "workdir"
    return prepare(sample=sample_dir, out=out, repo_root=repo_root)


@pytest.fixture
def run_dir(tmp_path: Path) -> Path:
    d = tmp_path / "run"
    d.mkdir()
    return d
