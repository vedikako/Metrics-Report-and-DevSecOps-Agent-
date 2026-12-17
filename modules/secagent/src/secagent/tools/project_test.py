"""Run the repo test command as an argument list. Never shell=True."""

from __future__ import annotations

import shlex
import subprocess
import sys
from pathlib import Path

TEST_TIMEOUT_SECONDS = 60

_DEFAULT_SCRIPT = """
import json, pathlib, sys
root = pathlib.Path(".")
pkg = root / "package.json"
if pkg.is_file():
    json.loads(pkg.read_text(encoding="utf-8"))
req = root / "requirements.txt"
if req.is_file():
    for line in req.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "==" not in line:
            sys.exit(1)
oss = root / "openssl.version"
if oss.is_file() and not oss.read_text(encoding="utf-8").strip():
    sys.exit(1)
pom = root / "pom.xml"
if pom.is_file() and "<" not in pom.read_text(encoding="utf-8"):
    sys.exit(1)
print("ok")
""".strip()


def default_test_argv() -> list[str]:
    return [sys.executable, "-c", _DEFAULT_SCRIPT]


def load_test_argv(repo: Path) -> list[str]:
    """Argument list from secagent-test.txt, or the default manifest parse."""
    path = repo / "secagent-test.txt"
    line = ""
    if path.is_file():
        for raw in path.read_text(encoding="utf-8").splitlines():
            stripped = raw.strip()
            if stripped and not stripped.startswith("#"):
                line = stripped
                break
    if not line:
        return default_test_argv()
    argv = shlex.split(line, posix=True)
    if not argv:
        return default_test_argv()
    if argv[0].lower() in {"python", "python3", "py"}:
        argv[0] = sys.executable
    return argv


def run_project_tests(repo: Path) -> tuple[bool, int]:
    """Return (passed, exit_code). Timeout is 60 seconds. shell is never True."""
    argv = load_test_argv(repo)
    try:
        result = subprocess.run(
            argv,
            cwd=str(repo),
            capture_output=True,
            text=True,
            shell=False,
            timeout=TEST_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, 124
    return result.returncode == 0, result.returncode
