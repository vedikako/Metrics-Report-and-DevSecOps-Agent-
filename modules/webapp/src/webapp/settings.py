"""Fixed locations the web app is allowed to touch."""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_MAP_BYTES = 1 * 1024 * 1024

# The only bind address. There is no option to change it.
BIND_HOST = "127.0.0.1"
DEFAULT_PORT = 5000


def find_repo_root() -> Path:
    env = os.environ.get("WEBAPP_REPO_ROOT")
    if env:
        return Path(env).resolve()
    here = Path(__file__).resolve()
    for candidate in here.parents:
        if (candidate / "config").is_dir() and (candidate / "modules" / "metrics").is_dir():
            return candidate
    # modules/webapp/src/webapp/settings.py -> repo root is parents[4]
    return here.parents[4]


def find_metricsctl(repo_root: Path) -> Path | None:
    """METRICSCTL env, then common build folders, then PATH."""
    exe = "metricsctl.exe" if sys.platform == "win32" else "metricsctl"
    env = os.environ.get("METRICSCTL")
    candidates: list[Path] = []
    if env:
        candidates.append(Path(env))
    candidates += [
        repo_root / "build" / exe,
        repo_root / "build" / "Release" / exe,
        Path("C:/build/incedo") / exe,
        Path("C:/build/incedo/Release") / exe,
        Path.home() / "build" / "incedo" / exe,
    ]
    for c in candidates:
        if c.is_file():
            return c.resolve()
    found = shutil.which("metricsctl")
    return Path(found).resolve() if found else None


@dataclass
class Settings:
    repo_root: Path
    sessions_dir: Path
    runs_dir: Path
    metricsctl: Path | None
    python: str = sys.executable
    port: int = DEFAULT_PORT
    samples: dict[str, Path] = field(default_factory=dict)
    mock_scripts: dict[str, Path] = field(default_factory=dict)

    @property
    def demo_csv(self) -> Path:
        return self.repo_root / "modules" / "metrics" / "data" / "demo.csv"

    @property
    def uploads_dir(self) -> Path:
        return self.sessions_dir / "_uploads"

    @property
    def explained_doc(self) -> Path:
        return self.repo_root / "docs" / "PROJECT_EXPLAINED.md"


def default_settings(**overrides) -> Settings:
    root = Path(overrides.pop("repo_root", None) or find_repo_root()).resolve()
    fixtures = root / "modules" / "secagent" / "tests" / "fixtures"
    s = Settings(
        repo_root=root,
        sessions_dir=Path(overrides.pop("sessions_dir", None) or root / "sessions").resolve(),
        runs_dir=Path(overrides.pop("runs_dir", None) or root / "runs").resolve(),
        metricsctl=overrides.pop("metricsctl", None) or find_metricsctl(root),
        port=int(overrides.pop("port", None) or DEFAULT_PORT),
        samples={
            "vulnerable-app": root / "samples" / "vulnerable-app",
            "repo-fail-tests": root / "tests" / "fixtures" / "repo-fail-tests",
        },
        mock_scripts={
            "route_order_fix": fixtures / "route_order_fix.jsonl",
            "route_order_fix_alt": fixtures / "route_order_fix_alt.jsonl",
            "route_false_claim": fixtures / "route_false_claim.jsonl",
        },
    )
    if overrides:
        raise TypeError(f"unknown settings: {sorted(overrides)}")
    return s
