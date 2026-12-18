"""Phase 5: remediate, sandbox upgrade, cache re-scan, rollback."""

from __future__ import annotations

import json
import logging
import re
import subprocess
import sys
from pathlib import Path

import pytest

from secagent.agents.remediate import run as remediate_run
from secagent.agents.report import CACHE_RESCAN_SENTENCE
from secagent.agents.upgrade import run as upgrade_run
from secagent.cli import main
from secagent.git_safety import GitSafetyError, run_git
from secagent.graph import run_scan
from secagent.llm import LlmClient
from secagent.policy import PROMPT_MODE_ENABLED, check_call
from secagent.prepare import prepare
from secagent.registry import build_default_registry
from secagent.state import new_state
from secagent.tools.manifests import inventory_repo
from secagent.tools.project_test import load_test_argv
from secagent.tools.versions import allowed_versions, versions_for
from secagent.tools.vuln_cache import lookup_cache, scan_components

FIX_ORDER = ["sbom", "vuln", "license", "remediate", "upgrade", "verify", "report"]
ALT_ORDER = ["sbom", "vuln", "remediate", "upgrade", "verify", "license", "report"]
CVE_RE = re.compile(r"CVE-\d{4}-\d+")


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        shell=False,
        check=True,
    )
    return result.stdout.strip()


def _history(state: dict) -> list[str]:
    return [h["agent"] for h in state.get("history") or []]


def _run(
    repo: Path,
    run_dir: Path,
    script: Path,
    repo_root: Path,
    run_id: str,
    mode: str = "auto",
) -> dict:
    llm = LlmClient({"provider": "mock"}, repo_root=repo_root)
    llm.set_mock_script(script)
    state = new_state(run_id, str(repo), mode)
    return run_scan(state, run_dir, llm=llm)


def _pins(repo: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    for line in (repo / "requirements.txt").read_text(encoding="utf-8").splitlines():
        if "==" in line and not line.strip().startswith("#"):
            name, ver = line.split("==", 1)
            pins[name.strip()] = ver.strip()
    pkg = json.loads((repo / "package.json").read_text(encoding="utf-8"))
    for name, ver in (pkg.get("dependencies") or {}).items():
        pins[name] = str(ver).lstrip("^~>=<")
    pins["openssl"] = (repo / "openssl.version").read_text(encoding="utf-8").strip()
    return pins


def _assert_good_pins(repo: Path) -> None:
    good = json.loads((repo / "good-versions.json").read_text(encoding="utf-8"))
    pins = _pins(repo)
    # good-versions.json suggests 2.32.4 and 4.17.21, but the cache shows both leave a CVE open.
    assert pins["requests"] == "2.33.0"
    assert pins["lodash"] == "4.18.0"
    assert pins["openssl"] == good["openssl"]
    assert pins["gnureadline"] == good["gnureadline"]


def _assert_original_pins(repo: Path) -> None:
    pins = _pins(repo)
    assert pins["requests"] == "2.19.1"
    assert pins["lodash"] == "4.17.15"
    assert pins["openssl"] == "1.0.1f"


def _forbid_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    def _no_input(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("auto mode must not prompt")

    monkeypatch.setattr("builtins.input", _no_input)


def test_openssl_cache_matches_sample_pin(repo_root: Path, sample_dir: Path) -> None:
    cache_dir = repo_root / "modules" / "secagent" / "data" / "vuln-cache"
    cache = json.loads((cache_dir / "openssl-1.0.1f.json").read_text(encoding="utf-8"))
    pin = (sample_dir / "openssl.version").read_text(encoding="utf-8").strip()
    good = json.loads((sample_dir / "good-versions.json").read_text(encoding="utf-8"))
    assert pin == "1.0.1f"
    assert cache["version"] == pin
    assert cache["source"] == "osv"
    assert cache["retrieval_date"]
    assert cache["findings"]
    assert good["openssl"] == "1.1.1w"
    assert good["openssl"] != pin
    assert not (cache_dir / f"openssl-{good['openssl']}.json").exists()
    assert not (cache_dir / "openssl-1.0.2k.json").exists()
    vulnerable = lookup_cache(
        [{"name": "openssl", "version": pin, "ecosystem": "OpenSSL"}],
        cache_dir,
    )
    fixed = lookup_cache(
        [{"name": "openssl", "version": good["openssl"], "ecosystem": "OpenSSL"}],
        cache_dir,
    )
    assert {item["cve"] for item in vulnerable} == {item["cve"] for item in cache["findings"]}
    assert fixed == []


def test_phase5_agents_registered() -> None:
    reg = build_default_registry()
    assert reg.get("remediate").description == (
        "propose manifest upgrades that remove found CVEs, using only fixed versions supplied by tools"
    )
    assert reg.get("upgrade").description == (
        "apply an approved remediation plan to manifests on a new git branch"
    )
    assert reg.get("verify").description == (
        "run the project test command and re-scan manifest pins against the vulnerability cache; "
        "roll back the branch if tests fail or the cache still reports CVEs"
    )
    assert PROMPT_MODE_ENABLED is True


def test_policy_prerequisites() -> None:
    state = new_state("pol", "/tmp/x", "auto")
    assert check_call("remediate", state) == "remediate requires vulnerability findings"
    assert "non-empty" in (check_call("upgrade", state) or "")
    assert check_call("verify", state) == "verify requires an upgrade result"
    state["vulnerabilities"] = {"findings": [{"cve": "CVE-2018-18074"}]}
    assert check_call("remediate", state) is None
    state["plan"] = {"actions": []}
    assert "non-empty" in (check_call("upgrade", state) or "")
    state["plan"] = {"actions": [{"package": "requests", "from": "2.19.1", "to": "2.32.4"}]}
    assert check_call("upgrade", state) is None
    state["upgrade"] = {"branch": "secagent/pol", "commit": "abc", "parent_sha": "def"}
    assert check_call("verify", state) is None


def test_auto_does_not_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    _forbid_prompt(monkeypatch)
    state = new_state("auto1", "/tmp/x", "auto")
    state["plan"] = {"actions": [{"package": "requests"}]}
    assert check_call("upgrade", state) is None


def test_ci_does_not_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    _forbid_prompt(monkeypatch)
    state = new_state("ci1", "/tmp/x", "ci")
    state["plan"] = {"actions": [{"package": "requests"}]}
    assert check_call("upgrade", state) is None


def test_prompt_no_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("builtins.input", lambda: "n")
    state = new_state("pr", "/tmp/x", "prompt")
    state["plan"] = {"actions": [{"package": "requests", "from": "1", "to": "2"}]}
    assert check_call("upgrade", state) == "upgrade requires approval"
    assert state["approved"] is False
    assert check_call("upgrade", state) == "upgrade requires approval"


def test_prompt_yes_allows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("builtins.input", lambda: "y")
    state = new_state("pr", "/tmp/x", "prompt")
    state["plan"] = {"actions": [{"package": "requests", "from": "1", "to": "2"}]}
    assert check_call("upgrade", state) is None
    assert state["approved"] is True


def test_cut_prompt_is_treated_as_auto(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("secagent.policy.PROMPT_MODE_ENABLED", False)
    _forbid_prompt(monkeypatch)
    state = new_state("cut", "/tmp/x", "prompt")
    state["plan"] = {"actions": [{"package": "requests"}]}
    assert check_call("upgrade", state) is None
    from secagent.agents.report import render_report

    text = render_report(state)
    assert text.startswith(CACHE_RESCAN_SENTENCE)
    assert "Prompt mode was cut; this run was treated as auto." in text


@pytest.mark.parametrize("cmd", [["push"], ["merge", "main"], ["clean", "-fd"]])
def test_refuses_push_merge_clean(cmd: list[str]) -> None:
    with pytest.raises(GitSafetyError):
        run_git(cmd, check=False)


def test_refuses_global_git_config() -> None:
    with pytest.raises(GitSafetyError, match="global"):
        run_git(["config", "--global", "user.name", "x"], check=False)


def test_sample_test_command_exits_zero(sample_dir: Path) -> None:
    argv = load_test_argv(sample_dir)
    assert isinstance(argv, list)
    assert argv[0] == sys.executable
    result = subprocess.run(
        argv,
        cwd=str(sample_dir),
        capture_output=True,
        text=True,
        shell=False,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0


def test_fail_fixture_command_exits_one(repo_root: Path) -> None:
    fixture = repo_root / "tests" / "fixtures" / "repo-fail-tests"
    argv = load_test_argv(fixture)
    assert argv[0] == sys.executable
    result = subprocess.run(
        argv,
        cwd=str(fixture),
        capture_output=True,
        text=True,
        shell=False,
        timeout=60,
        check=False,
    )
    assert result.returncode == 1


def test_remediate_drops_version_999(
    prepared_workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="secagent.agents.remediate")
    components = inventory_repo(prepared_workdir)
    state = new_state("drop", str(prepared_workdir), "auto")
    state["sbom"] = {"components": components}
    state["vulnerabilities"] = scan_components(components)
    patch = remediate_run(
        state,
        {
            "repo": str(prepared_workdir),
            "suggested_actions": [
                {
                    "manifest": "requirements.txt",
                    "package": "requests",
                    "from": "2.19.1",
                    "to": "9.9.9",
                    "cves": ["CVE-2018-18074"],
                }
            ],
        },
    )
    assert "9.9.9" not in json.dumps(patch)
    assert "discarded version 9.9.9" in caplog.text
    tos = {a["package"]: a["to"] for a in patch["plan"]["actions"]}
    assert tos["requests"] == "2.33.0"
    assert tos["lodash"] == "4.18.0"
    assert tos["openssl"] == "1.1.1w"
    allowed = allowed_versions(prepared_workdir)
    for action in patch["plan"]["actions"]:
        assert action["to"] in versions_for(allowed, action["package"])
        assert action["to"] != "9.9.9"


def test_happy_path_bumps_pins(
    monkeypatch: pytest.MonkeyPatch,
    prepared_workdir: Path,
    run_dir: Path,
    fixtures_dir: Path,
    repo_root: Path,
    sample_dir: Path,
) -> None:
    _forbid_prompt(monkeypatch)
    final = _run(
        prepared_workdir,
        run_dir,
        fixtures_dir / "route_order_fix.jsonl",
        repo_root,
        "happy1",
    )
    assert _history(final) == FIX_ORDER
    assert _history(final).index("remediate") < _history(final).index("upgrade")
    _assert_good_pins(prepared_workdir)
    assert (prepared_workdir / "good-versions.json").read_bytes() == (
        sample_dir / "good-versions.json"
    ).read_bytes()
    assert final["verify"]["tests_passed"] is True
    assert final["verify"]["remaining_cves"] == []
    assert final["verify"]["rolled_back"] is False
    assert final["verify"]["verification"] == "cache-rescan"
    sample_cves = {f["cve"] for f in final["vulnerabilities"]["findings"]}
    assert sample_cves
    assert not (sample_cves & set(final["verify"]["remaining_cves"]))
    assert _git(prepared_workdir, "rev-parse", "--abbrev-ref", "HEAD") == "secagent/happy1"
    assert _git(prepared_workdir, "rev-parse", "HEAD") == final["upgrade"]["commit"]
    assert final["upgrade"]["commit"] != final["upgrade"]["parent_sha"]
    assert _git(prepared_workdir, "status", "--porcelain") == ""
    report = Path(final["report_path"]).read_text(encoding="utf-8")
    assert report.startswith(CACHE_RESCAN_SENTENCE)
    assert "secagent/happy1" in report
    assert "`requirements.txt`" in report
    assert "2.19.1" in report and "2.33.0" in report
    assert "4.17.15" in report and "4.18.0" in report
    assert "1.0.1f" in report and "1.1.1w" in report
    assert "remaining CVEs: none" not in report
    assert "remaining CVEs: 10 proven fixed, 28 unknown (not proven fixed)" in report
    assert "rolled back: false" in report
    assert "a human must review and merge" in report
    assert "The change was rolled back because" not in report
    assert "No branch needs merging." not in report
    assert "cache-rescan" in report
    assert "9.9.9" not in report
    for cve in CVE_RE.findall(report):
        assert cve in sample_cves


def test_router_alternate_order_upgrade_after_remediate(
    monkeypatch: pytest.MonkeyPatch,
    prepared_workdir: Path,
    run_dir: Path,
    fixtures_dir: Path,
    repo_root: Path,
) -> None:
    _forbid_prompt(monkeypatch)
    final = _run(
        prepared_workdir,
        run_dir,
        fixtures_dir / "route_order_fix_alt.jsonl",
        repo_root,
        "alt1",
    )
    agents = _history(final)
    assert agents == ALT_ORDER
    assert agents != FIX_ORDER
    assert agents.index("remediate") < agents.index("upgrade")
    _assert_good_pins(prepared_workdir)
    assert final["verify"]["remaining_cves"] == []
    assert final["verify"]["rolled_back"] is False
    assert final["verify"]["verification"] == "cache-rescan"
    assert _git(prepared_workdir, "rev-parse", "--abbrev-ref", "HEAD") == "secagent/alt1"
    report = Path(final["report_path"]).read_text(encoding="utf-8")
    assert report.startswith(CACHE_RESCAN_SENTENCE)


def test_failing_tests_roll_back(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    run_dir: Path,
    fixtures_dir: Path,
    repo_root: Path,
) -> None:
    _forbid_prompt(monkeypatch)
    fixture = repo_root / "tests" / "fixtures" / "repo-fail-tests"
    workdir = prepare(sample=fixture, out=tmp_path / "workdir", repo_root=repo_root)
    before = {
        name: (workdir / name).read_bytes()
        for name in ("requirements.txt", "package.json", "openssl.version", "good-versions.json")
    }
    initial = _git(workdir, "rev-parse", "HEAD")
    final = _run(
        workdir,
        run_dir,
        fixtures_dir / "route_order_fix.jsonl",
        repo_root,
        "fail1",
        mode="auto",
    )
    assert final["verify"]["tests_passed"] is False
    assert final["verify"]["rolled_back"] is True
    assert final["verify"]["verification"] == "cache-rescan"
    assert _git(workdir, "rev-parse", "HEAD") == initial
    for name, raw in before.items():
        assert (workdir / name).read_bytes().replace(b"\r\n", b"\n") == raw.replace(b"\r\n", b"\n")
    _assert_original_pins(workdir)
    report = Path(final["report_path"]).read_text(encoding="utf-8")
    assert report.startswith(CACHE_RESCAN_SENTENCE)
    assert "rolled back: true" in report
    rollback = (
        "The change was rolled back because tests failed. "
        "The original versions are restored and the vulnerabilities listed above are still present. "
        "No branch needs merging."
    )
    assert rollback in report
    assert "remaining CVEs: none" not in report
    assert "a human must review and merge" not in report
    remaining_line = next(
        line for line in report.splitlines() if line.startswith("- remaining CVEs:")
    )
    original = [f["cve"] for f in final["vulnerabilities"]["findings"]]
    assert original
    for cve in original:
        assert cve in remaining_line


def test_upgrade_refused_without_plan(
    monkeypatch: pytest.MonkeyPatch,
    prepared_workdir: Path,
    run_dir: Path,
    fixtures_dir: Path,
    repo_root: Path,
) -> None:
    _forbid_prompt(monkeypatch)
    initial = _git(prepared_workdir, "rev-parse", "HEAD")
    final = _run(
        prepared_workdir,
        run_dir,
        fixtures_dir / "route_upgrade_before_plan.jsonl",
        repo_root,
        "noplan",
    )
    assert "upgrade" not in _history(final)
    assert final.get("upgrade") is None
    assert _git(prepared_workdir, "rev-parse", "HEAD") == initial
    _assert_original_pins(prepared_workdir)


def test_upgrade_refuses_monorepo(repo_root: Path) -> None:
    state = new_state("mono", str(repo_root), "auto")
    state["plan"] = {
        "actions": [
            {
                "manifest": "requirements.txt",
                "package": "requests",
                "from": "2.19.1",
                "to": "2.32.4",
                "cves": ["CVE-2018-18074"],
            }
        ]
    }
    with pytest.raises(GitSafetyError, match="monorepo"):
        upgrade_run(state, {"repo": str(repo_root)})


def test_upgrade_refuses_dirty_tree(
    prepared_workdir: Path,
) -> None:
    (prepared_workdir / "dirt.txt").write_text("x", encoding="utf-8")
    state = new_state("dirty", str(prepared_workdir), "auto")
    state["plan"] = {
        "actions": [
            {
                "manifest": "requirements.txt",
                "package": "requests",
                "from": "2.19.1",
                "to": "2.32.4",
                "cves": ["CVE-2018-18074"],
            }
        ]
    }
    with pytest.raises(GitSafetyError, match="dirty"):
        upgrade_run(state, {"repo": str(prepared_workdir)})
    _assert_original_pins(prepared_workdir)


def test_cli_refuses_monorepo(repo_root: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        ["run", "--repo", str(repo_root), "--mode", "auto", "--run-dir", str(tmp_path / "run")]
    )
    assert code == 1
    assert "monorepo" in capsys.readouterr().err


def test_cli_refuses_dirty_tree(
    prepared_workdir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (prepared_workdir / "dirt.txt").write_text("x", encoding="utf-8")
    code = main(
        [
            "run",
            "--repo",
            str(prepared_workdir),
            "--mode",
            "auto",
            "--run-dir",
            str(tmp_path / "run"),
        ]
    )
    assert code == 1
    assert "dirty" in capsys.readouterr().err
    _assert_original_pins(prepared_workdir)


def test_prompt_no_does_not_edit(
    monkeypatch: pytest.MonkeyPatch,
    prepared_workdir: Path,
    run_dir: Path,
    fixtures_dir: Path,
    repo_root: Path,
) -> None:
    calls = {"n": 0}

    def answer() -> str:
        calls["n"] += 1
        return "n"

    monkeypatch.setattr("builtins.input", answer)
    initial = _git(prepared_workdir, "rev-parse", "HEAD")
    final = _run(
        prepared_workdir,
        run_dir,
        fixtures_dir / "route_prompt_no.jsonl",
        repo_root,
        "promptno",
        mode="prompt",
    )
    assert calls["n"] == 1
    assert "upgrade" not in _history(final)
    assert _git(prepared_workdir, "rev-parse", "HEAD") == initial
    _assert_original_pins(prepared_workdir)


def test_prompt_yes_upgrades(
    monkeypatch: pytest.MonkeyPatch,
    prepared_workdir: Path,
    run_dir: Path,
    fixtures_dir: Path,
    repo_root: Path,
) -> None:
    calls = {"n": 0}

    def answer() -> str:
        calls["n"] += 1
        return "y"

    monkeypatch.setattr("builtins.input", answer)
    final = _run(
        prepared_workdir,
        run_dir,
        fixtures_dir / "route_order_fix.jsonl",
        repo_root,
        "promptyes",
        mode="prompt",
    )
    assert calls["n"] == 1
    assert _history(final).index("remediate") < _history(final).index("upgrade")
    _assert_good_pins(prepared_workdir)
    assert final["verify"]["rolled_back"] is False
    assert _git(prepared_workdir, "rev-parse", "--abbrev-ref", "HEAD") == "secagent/promptyes"
    report = Path(final["report_path"]).read_text(encoding="utf-8")
    assert report.startswith(CACHE_RESCAN_SENTENCE)
    assert "a human must review and merge" in report
