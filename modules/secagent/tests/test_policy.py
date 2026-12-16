"""Policy prerequisites."""

from __future__ import annotations

from pathlib import Path

from secagent.graph import run_scan
from secagent.llm import LlmClient
from secagent.policy import check_call
from secagent.state import new_state


def test_policy_blocks_vuln_before_sbom() -> None:
    state = new_state("p1", "/tmp/x", "auto")
    assert check_call("vuln", state) is not None
    assert check_call("license", state) is not None
    assert check_call("sbom", state) is None


def test_policy_blocks_report_without_data() -> None:
    state = new_state("p2", "/tmp/x", "auto")
    assert check_call("report", state) is not None
    state["sbom"] = {"components": [{"name": "x", "version": "1"}]}
    assert check_call("report", state) is None


def test_graph_rejects_vuln_before_sbom(
    prepared_workdir: Path, run_dir: Path, fixtures_dir: Path, repo_root: Path
) -> None:
    llm = LlmClient({"provider": "mock"}, repo_root=repo_root)
    llm.set_mock_script(fixtures_dir / "route_vuln_before_sbom.jsonl")
    state = new_state("p3", str(prepared_workdir), "auto")
    final = run_scan(state, run_dir, llm=llm)
    agents = [h["agent"] for h in final["history"]]
    assert agents[0] == "sbom"
    assert "vuln" in agents
    # vuln must not appear before sbom
    assert agents.index("sbom") < agents.index("vuln")
