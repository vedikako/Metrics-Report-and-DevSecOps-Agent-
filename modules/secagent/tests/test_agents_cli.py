"""CLI agents listing and e2e prepare+run with mock."""

from __future__ import annotations

from pathlib import Path

from secagent.agents.report import CACHE_RESCAN_SENTENCE
from secagent.cli import main
from secagent.graph import run_scan
from secagent.llm import LlmClient
from secagent.prepare import prepare
from secagent.registry import build_default_registry
from secagent.state import new_state


def test_agents_lists_registered() -> None:
    reg = build_default_registry()
    assert set(reg.names()) == {
        "sbom",
        "vuln",
        "license",
        "remediate",
        "upgrade",
        "verify",
        "report",
    }


def test_cli_agents(capsys) -> None:
    assert main(["agents"]) == 0
    out = capsys.readouterr().out
    for name in ("sbom", "vuln", "license", "remediate", "upgrade", "verify", "report"):
        assert name in out


def test_e2e_prepare_and_run_writes_report(
    tmp_path: Path, sample_dir: Path, repo_root: Path, fixtures_dir: Path
) -> None:
    run_dir = tmp_path / "run"
    workdir = prepare(sample=sample_dir, out=run_dir / "workdir", repo_root=repo_root)
    llm = LlmClient({"provider": "mock"}, repo_root=repo_root)
    llm.set_mock_script(fixtures_dir / "route_order_sbom_vuln_license.jsonl")
    state = new_state(run_dir.name, str(workdir), "auto")
    final = run_scan(state, run_dir, llm=llm)
    report = Path(final["report_path"])
    text = report.read_text(encoding="utf-8")
    assert text.startswith(CACHE_RESCAN_SENTENCE)
    assert "CVE-" in text
    assert "GPL-3.0" in text or "deny" in text
    cves_in_state = {f["cve"] for f in final["vulnerabilities"]["findings"]}
    for cve in cves_in_state:
        assert cve in text
