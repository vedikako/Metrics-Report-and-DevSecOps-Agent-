"""secagent CLI: agents, prepare, run."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from secagent.git_safety import GitSafetyError, assert_safe_repo
from secagent.graph import run_scan
from secagent.llm import LlmClient, load_llm_config
from secagent.paths import find_repo_root
from secagent.policy import load_policy
from secagent.prepare import new_run_id, prepare
from secagent.registry import build_default_registry
from secagent.state import new_state, save_state


def cmd_agents(_: argparse.Namespace) -> int:
    reg = build_default_registry()
    for entry in reg.items():
        print(f"{entry.name}: {entry.description}")
    return 0


def cmd_prepare(args: argparse.Namespace) -> int:
    root = find_repo_root()
    sample = Path(args.sample) if args.sample else root / "samples" / "vulnerable-app"
    if not sample.is_absolute():
        sample = (Path.cwd() / sample).resolve()
    out = Path(args.out).resolve() if args.out else None
    workdir = prepare(sample=sample, out=out, repo_root=root)
    print(workdir)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    root = find_repo_root()
    policy = load_policy(root)
    if args.osv:
        policy = {**policy, "osv_enabled": True}

    run_id = args.run_id or new_run_id()
    if args.run_dir:
        run_dir = Path(args.run_dir).resolve()
    else:
        run_dir = (root / "runs" / run_id).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    if args.prepare:
        sample = Path(args.prepare)
        if not sample.is_absolute():
            sample = (Path.cwd() / sample).resolve()
        workdir = prepare(sample=sample, out=run_dir / "workdir", repo_root=root)
        repo = workdir
    else:
        if not args.repo:
            print("error: --repo is required unless --prepare is set", file=sys.stderr)
            return 2
        repo = Path(args.repo)
        if not repo.is_absolute():
            repo = (Path.cwd() / repo).resolve()

    try:
        repo = assert_safe_repo(repo)
    except GitSafetyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    cfg = load_llm_config(root)
    if args.mock_script:
        cfg["provider"] = "mock"
        cfg["mock_script"] = str(Path(args.mock_script).resolve())
    llm = LlmClient(cfg, repo_root=root)

    state = new_state(run_id=run_dir.name, repo=str(repo), mode=args.mode)
    save_state(run_dir / "state.json", state)
    final = run_scan(state, run_dir, llm=llm, policy=policy)
    report = final.get("report_path")
    if report:
        print(report)
    else:
        print(run_dir / "state.json")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secagent")
    sub = parser.add_subparsers(dest="command", required=True)

    p_agents = sub.add_parser("agents", help="list registered agents")
    p_agents.set_defaults(func=cmd_agents)

    p_prep = sub.add_parser("prepare", help="copy sample to a sandbox workdir and git-init")
    p_prep.add_argument(
        "--sample",
        default=None,
        help="sample project path (default: samples/vulnerable-app)",
    )
    p_prep.add_argument(
        "--out",
        default=None,
        help="workdir path (default: runs/<id>/workdir)",
    )
    p_prep.set_defaults(func=cmd_prepare)

    p_run = sub.add_parser("run", help="run the scan graph on a prepared repo")
    p_run.add_argument("--repo", default=None, help="path to prepared git workdir")
    p_run.add_argument(
        "--prepare",
        default=None,
        metavar="SAMPLE",
        help="copy SAMPLE then run (creates runs/<id>/workdir)",
    )
    p_run.add_argument("--mode", choices=["auto", "prompt", "ci"], default="auto")
    p_run.add_argument("--run-dir", default=None, help="runs/<id> directory")
    p_run.add_argument("--run-id", default=None, help="run id when --run-dir omitted")
    p_run.add_argument("--mock-script", default=None, help="JSONL router fixture for mock LLM")
    p_run.add_argument("--osv", action="store_true", help="enable live OSV queries")
    p_run.set_defaults(func=cmd_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
