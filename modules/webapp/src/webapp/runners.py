"""The only programs the web app may start.

Every command is an argument list built here from server-side values. No
user text becomes a command string, nothing runs through a shell, and each
argument list is checked against a fixed shape before it is executed.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from webapp.proc import ProcessTimeout, TreeProcess, run_tree  # noqa: F401
from webapp.settings import Settings

SECAGENT_MODES = ("auto", "prompt")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
LIVE_TARGET_RE = re.compile(r"^(?:[0-9]{1,10}|[A-Za-z0-9][A-Za-z0-9._-]{0,63})$")


class CommandNotAllowed(Exception):
    """Raised for any command outside the allowlist."""


def _inside(path: Path, base: Path) -> bool:
    try:
        return path.resolve().is_relative_to(base.resolve())
    except (OSError, ValueError):
        return False


def _clean(arg: object) -> str:
    if not isinstance(arg, str) or "\x00" in arg or "\n" in arg or "\r" in arg:
        raise CommandNotAllowed("argument is not a plain string")
    return arg


# ---------------------------------------------------------------- builders


def metrics_replay(s: Settings, csv: Path, out: Path, map_path: Path | None = None) -> list[str]:
    if s.metricsctl is None:
        raise CommandNotAllowed("metricsctl was not found; build it or set METRICSCTL")
    argv = [str(s.metricsctl), "replay", "--csv", str(csv), "--out", str(out)]
    if map_path is not None:
        argv += ["--map", str(map_path)]
    check_argv(s, argv)
    return argv


def metrics_analyze(s: Settings, session: Path) -> list[str]:
    if s.metricsctl is None:
        raise CommandNotAllowed("metricsctl was not found; build it or set METRICSCTL")
    argv = [str(s.metricsctl), "analyze", "--session", str(session)]
    check_argv(s, argv)
    return argv


def metrics_live(s: Settings) -> list[str]:
    if s.metricsctl is None:
        raise CommandNotAllowed("metricsctl was not found; build it or set METRICSCTL")
    argv = [str(s.metricsctl)]
    check_argv(s, argv)
    return argv


def secagent_agents(s: Settings) -> list[str]:
    argv = [s.python, "-m", "secagent", "agents"]
    check_argv(s, argv)
    return argv


def secagent_run(
    s: Settings, sample_key: str, mode: str, run_dir: Path, mock_key: str | None
) -> list[str]:
    if sample_key not in s.samples:
        raise CommandNotAllowed(f"unknown sample {sample_key!r}")
    if mode not in SECAGENT_MODES:
        raise CommandNotAllowed(f"unknown mode {mode!r}")
    argv = [
        s.python, "-m", "secagent", "run",
        "--prepare", str(s.samples[sample_key]),
        "--mode", mode,
        "--run-dir", str(run_dir),
    ]
    if mock_key is not None:
        if mock_key not in s.mock_scripts:
            raise CommandNotAllowed(f"unknown mock script {mock_key!r}")
        argv += ["--mock-script", str(s.mock_scripts[mock_key])]
    check_argv(s, argv)
    return argv


def git_diff(s: Settings, workdir: Path, parent: str, commit: str) -> list[str]:
    """Read-only diff between two commits inside runs/<id>/workdir."""
    argv = [
        "git", "--no-pager", "-C", str(workdir), "diff",
        "--no-color", "--no-ext-diff", "--no-textconv", parent, commit,
    ]
    check_argv(s, argv)
    return argv


# ---------------------------------------------------------------- checker


def _flag_pairs(args: list[str], allowed: set[str], required: set[str]) -> dict[str, str]:
    if len(args) % 2:
        raise CommandNotAllowed("flags must come in pairs")
    out: dict[str, str] = {}
    for i in range(0, len(args), 2):
        flag, value = args[i], args[i + 1]
        if flag not in allowed or flag in out:
            raise CommandNotAllowed(f"flag {flag!r} not allowed")
        out[flag] = value
    if not required <= set(out):
        raise CommandNotAllowed("required flag missing")
    return out


def check_argv(s: Settings, argv: list[str]) -> None:
    """Accept only the fixed command shapes. Raise CommandNotAllowed otherwise."""
    if not isinstance(argv, list) or not argv:
        raise CommandNotAllowed("empty command")
    argv = [_clean(a) for a in argv]
    exe, rest = argv[0], argv[1:]

    if s.metricsctl is not None and exe == str(s.metricsctl):
        if not rest:
            return  # interactive live capture, driven through stdin
        if rest[0] == "replay":
            f = _flag_pairs(rest[1:], {"--csv", "--out", "--map"}, {"--csv", "--out"})
            csv = Path(f["--csv"])
            if not (csv == s.demo_csv or _inside(csv, s.uploads_dir)):
                raise CommandNotAllowed("replay csv must be the demo or a server-saved upload")
            if not _inside(Path(f["--out"]), s.sessions_dir):
                raise CommandNotAllowed("replay output must be under sessions/")
            if "--map" in f and not _inside(Path(f["--map"]), s.uploads_dir):
                raise CommandNotAllowed("replay map must be a server-saved upload")
            return
        if rest[0] == "analyze":
            f = _flag_pairs(rest[1:], {"--session"}, {"--session"})
            if not _inside(Path(f["--session"]), s.sessions_dir):
                raise CommandNotAllowed("analyze session must be under sessions/")
            return
        raise CommandNotAllowed(f"metricsctl subcommand {rest[0]!r} not allowed")

    if exe == s.python and rest[:2] == ["-m", "secagent"]:
        sub = rest[2:]
        if sub == ["agents"]:
            return
        if sub and sub[0] == "run":
            f = _flag_pairs(
                sub[1:],
                {"--prepare", "--mode", "--run-dir", "--mock-script"},
                {"--prepare", "--mode", "--run-dir"},
            )
            if f["--prepare"] not in {str(p) for p in s.samples.values()}:
                raise CommandNotAllowed("sample is not one of the fixed sample projects")
            if f["--mode"] not in SECAGENT_MODES:
                raise CommandNotAllowed("mode not allowed")
            run_dir = Path(f["--run-dir"])
            if not _inside(run_dir, s.runs_dir) or run_dir.resolve() == s.runs_dir.resolve():
                raise CommandNotAllowed("run dir must be under runs/")
            if "--mock-script" in f and f["--mock-script"] not in {
                str(p) for p in s.mock_scripts.values()
            }:
                raise CommandNotAllowed("mock script is not one of the fixed fixtures")
            return
        raise CommandNotAllowed("secagent subcommand not allowed")

    if exe == "git" and len(rest) == 9 and rest[0] == "--no-pager" and rest[1] == "-C":
        workdir = Path(rest[2])
        if rest[3:7] != ["diff", "--no-color", "--no-ext-diff", "--no-textconv"]:
            raise CommandNotAllowed("only git diff is allowed")
        if workdir.name != "workdir" or not _inside(workdir, s.runs_dir):
            raise CommandNotAllowed("git diff only inside runs/<id>/workdir")
        if not (_HEX40.match(rest[7]) and _HEX40.match(rest[8])):
            raise CommandNotAllowed("git diff needs two full commit ids")
        return

    raise CommandNotAllowed(f"program {exe!r} not allowed")


# ---------------------------------------------------------------- execution


def child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if extra:
        env.update(extra)
    return env


def git_env() -> dict[str, str]:
    """Environment for git diff: no pager, no external diff program."""
    env = child_env()
    env.pop("GIT_EXTERNAL_DIFF", None)
    env["GIT_PAGER"] = "cat"
    env["PAGER"] = "cat"
    return env


def run_checked(
    s: Settings,
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    timeout: float = 120,
) -> subprocess.CompletedProcess[str]:
    """Run an allowlisted command. Raises ProcessTimeout after killing its tree."""
    check_argv(s, argv)
    return run_tree(argv, cwd=str(cwd), env=env or child_env(), timeout=timeout)


def popen_checked(
    s: Settings,
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
) -> TreeProcess:
    """Start an allowlisted command in the background with stdin/stdout pipes."""
    check_argv(s, argv)
    return TreeProcess(
        argv,
        cwd=str(cwd),
        env=env or child_env(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
