"""Router freedom: graph follows scripted orders; no hardcoded agent edges."""

from __future__ import annotations

from pathlib import Path

from secagent.graph import run_scan
from secagent.llm import LlmClient
from secagent.state import new_state


def _history_agents(state: dict) -> list[str]:
    return [h["agent"] for h in state.get("history") or []]


def test_router_follows_sbom_vuln_license(
    prepared_workdir: Path, run_dir: Path, fixtures_dir: Path, repo_root: Path
) -> None:
    llm = LlmClient({"provider": "mock"}, repo_root=repo_root)
    llm.set_mock_script(fixtures_dir / "route_order_sbom_vuln_license.jsonl")
    state = new_state("t1", str(prepared_workdir), "auto")
    final = run_scan(state, run_dir, llm=llm)
    assert _history_agents(final) == ["sbom", "vuln", "license", "report"]
    assert final.get("vulnerabilities", {}).get("findings")
    assert any(r.get("verdict") == "deny" for r in final["licenses"]["results"])


def test_router_follows_license_before_vuln(
    prepared_workdir: Path, run_dir: Path, fixtures_dir: Path, repo_root: Path
) -> None:
    llm = LlmClient({"provider": "mock"}, repo_root=repo_root)
    llm.set_mock_script(fixtures_dir / "route_order_sbom_license_vuln.jsonl")
    state = new_state("t2", str(prepared_workdir), "auto")
    final = run_scan(state, run_dir, llm=llm)
    assert _history_agents(final) == ["sbom", "license", "vuln", "report"]


def test_unknown_agent_rejected_and_retried(
    prepared_workdir: Path, run_dir: Path, fixtures_dir: Path, repo_root: Path
) -> None:
    llm = LlmClient({"provider": "mock"}, repo_root=repo_root)
    llm.set_mock_script(fixtures_dir / "route_unknown_agent.jsonl")
    state = new_state("t3", str(prepared_workdir), "auto")
    final = run_scan(state, run_dir, llm=llm)
    agents = _history_agents(final)
    assert "agent_does_not_exist" not in agents
    assert agents[0] == "sbom"
    assert "report" in agents
