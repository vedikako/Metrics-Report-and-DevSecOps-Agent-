"""Live models may wrap JSON replies in a Markdown code fence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from secagent.graph import run_scan
from secagent.llm import LlmClient
from secagent.state import new_state


def _client(tmp_path: Path, repo_root: Path, replies: list[str]) -> LlmClient:
    cfg = {"provider": "mock", "log_path": str(tmp_path / "llm.jsonl")}
    llm = LlmClient(cfg, repo_root=repo_root)
    llm._mock_lines = replies
    return llm


@pytest.mark.parametrize(
    "reply",
    [
        '{"ok": true}',
        '```json\n{"ok": true}\n```',
        '```\n{"ok": true}\n```',
        '```json\r\n{\r\n  "ok": true\r\n}\r\n```\r\n',
        '\ufeff \n```json\n{"ok": true}\n```\n\n',
        '```json\n{"ok": true}',
    ],
)
def test_json_reply_is_parsed(tmp_path: Path, repo_root: Path, reply: str) -> None:
    llm = _client(tmp_path, repo_root, [reply])
    data, err = llm.complete_json("ping", "ping", schema_hint={"ok": None})
    assert err is None
    assert data == {"ok": True}


def test_backticks_inside_a_value_are_kept(tmp_path: Path, repo_root: Path) -> None:
    value = {"rationale": "use ```x``` here"}
    llm = _client(tmp_path, repo_root, [f"```json\n{json.dumps(value)}\n```"])
    assert llm.complete_json("remediate", "x") == (value, None)


def test_non_json_reply_is_rejected_and_shown_in_error(tmp_path: Path, repo_root: Path) -> None:
    llm = _client(tmp_path, repo_root, ["Sure, calling sbom", "Sure, calling sbom"])
    data, err = llm.complete_json("route", "x")
    assert data is None
    assert "invalid JSON" in err
    assert "Sure, calling sbom" in err


def test_fenced_router_replies_do_not_degrade(
    tmp_path: Path, prepared_workdir: Path, run_dir: Path, fixtures_dir: Path, repo_root: Path
) -> None:
    script = (fixtures_dir / "route_order_sbom_vuln_license.jsonl").read_text(encoding="utf-8")
    lines = [ln for ln in script.splitlines() if ln.strip() and not ln.startswith("#")]
    llm = _client(tmp_path, repo_root, [f"```json\n{ln}\n```" for ln in lines])
    final = run_scan(new_state("fenced", str(prepared_workdir), "auto"), run_dir, llm=llm)
    assert not final.get("degraded")
    assert [h["agent"] for h in final["history"]] == ["sbom", "vuln", "license", "report"]
