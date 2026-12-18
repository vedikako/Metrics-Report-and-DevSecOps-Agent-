"""Per-CVE verdicts, version choice, and the check on model-written claims."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from secagent.agents.report import review_ai_text
from secagent.graph import run_scan
from secagent.llm import LlmClient
from secagent.state import new_state
from secagent.tools.claims import check_claims, clean_text
from secagent.tools.evidence import (
    FIXED,
    STILL_OPEN,
    UNKNOWN,
    breaking_risk,
    judge,
    judge_all,
    version_key,
)
from secagent.tools.versions import choose_upgrade
from secagent.tools.vuln_cache import load_cache_records, scan_components


def _finding(name: str, version: str, fixed: list[str], cve: str = "CVE-2020-1") -> dict:
    return {"name": name, "version": version, "cve": cve, "fixed_versions": fixed}


@pytest.mark.parametrize(
    ("package", "older", "newer"),
    [
        ("lodash", "4.17.9", "4.17.15"),
        ("openssl", "1.0.1f", "1.0.1g"),
        ("openssl", "1.0.1", "1.0.1a"),
        ("openssl", "1.0.1z", "1.0.1za"),
        ("openssl", "1.0.2u", "1.1.1"),
    ],
)
def test_version_order(package: str, older: str, newer: str) -> None:
    assert version_key(package, older) < version_key(package, newer)


def test_versions_that_cannot_be_ordered() -> None:
    assert version_key("x", "2.0") == version_key("x", "2.0.0")
    for odd in ("2.0.0rc1", "2.0.0-beta.1", "2.0a", "latest", ""):
        assert version_key("x", odd) is None


@pytest.mark.parametrize(
    ("fixed", "target", "verdict"),
    [
        (["1.5"], "1.5.0", FIXED),
        (["1.5"], "2.0", FIXED),
        (["1.5"], "1.4.9", STILL_OPEN),
        (["1.5"], "1.0", STILL_OPEN),  # unchanged pin
        ([], "9.0", UNKNOWN),
        (["1.5"], "2.0rc1", UNKNOWN),
        (["1.5"], "", UNKNOWN),
        (["1.5", "2.3"], "2.0", UNKNOWN),  # past one release line, short of the other
        (["1.5", "2.3"], "1.5", FIXED),
        (["1.5", "2.3"], "2.4", FIXED),
        (["1.5", "2.3"], "1.4", STILL_OPEN),
    ],
)
def test_judge(fixed: list[str], target: str, verdict: str) -> None:
    got, evidence = judge(_finding("x", "1.0", fixed), target)
    assert got == verdict
    assert evidence


def test_record_for_the_new_version_overrides_the_fixed_version() -> None:
    record = {"findings": [{"cve": "CVE-2020-1"}]}
    assert judge(_finding("x", "1.0", ["1.5"]), "1.5", record)[0] == STILL_OPEN


def test_real_cache_reports_cves_left_open_by_an_incomplete_bump() -> None:
    components = [
        {"name": "requests", "version": "2.19.1", "ecosystem": "PyPI"},
        {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
    ]
    findings = scan_components(components)["findings"]
    rows = judge_all(findings, {"requests": "2.32.4", "lodash": "4.17.21"}, load_cache_records())
    assert {r["cve"] for r in rows if r["verdict"] == STILL_OPEN} == {
        "CVE-2026-25645",
        "CVE-2025-13465",
        "CVE-2026-4800",
    }


def test_heartbleed_is_found_and_proven_fixed() -> None:
    findings = scan_components([{"name": "openssl", "version": "1.0.1f", "ecosystem": "OpenSSL"}])[
        "findings"
    ]
    rows = judge_all(findings, {"openssl": "3.5.10"}, load_cache_records())
    (row,) = [r for r in rows if r["cve"] == "CVE-2014-0160"]
    assert row["verdict"] == FIXED
    assert "1.0.1g" in row["evidence"] and "2026-12-19" in row["evidence"]


def test_choose_upgrade_passes_over_a_pin_that_leaves_cves_open() -> None:
    findings = [_finding("x", "1.0", ["1.2"], "CVE-1"), _finding("x", "1.0", ["1.4"], "CVE-2")]
    allowed = {"x": {"1.2", "1.4", "0.9"}}
    target, note = choose_upgrade("x", "1.0", allowed, {"x": "1.2"}, findings, [])
    assert target == "1.4"
    assert "1.2" in note and "CVE-2" in note
    # A good pin that fixes everything is kept, even when a smaller jump would do.
    allowed["x"].add("2.0")
    assert choose_upgrade("x", "1.0", allowed, {"x": "2.0"}, findings, []) == ("2.0", None)


def test_choose_upgrade_never_downgrades() -> None:
    findings = [_finding("x", "1.0", [])]
    assert choose_upgrade("x", "1.0", {"x": {"0.9"}}, {"x": "0.9"}, findings, []) == (None, None)


@pytest.mark.parametrize(
    ("package", "before", "after", "risk"),
    [
        ("x", "1.9.0", "2.0.0", "likely"),
        ("x", "0.1.0", "0.2.0", "likely"),
        ("x", "1.1.0", "1.2.0", "possible"),
        ("x", "1.1.1", "1.1.2", "low"),
        ("openssl", "1.0.1f", "1.1.1w", "likely"),
        ("openssl", "1.0.1f", "1.0.1g", "low"),
        ("x", "1.0", "1.1rc1", "unknown"),
    ],
)
def test_breaking_risk(package: str, before: str, after: str, risk: str) -> None:
    assert breaking_risk(package, before, after) == risk


ROWS = [
    {"cve": "CVE-2020-1111", "package": "lodash", "verdict": FIXED},
    {"cve": "CVE-2020-2222", "package": "lodash", "verdict": FIXED},
    {"cve": "CVE-2016-3333", "package": "openssl", "verdict": UNKNOWN},
]
CVES = {r["cve"] for r in ROWS}
VERSIONS = {"4.17.15", "4.18.0", "1.0.1f", "1.1.1w"}


@pytest.mark.parametrize(
    "text",
    [
        "All CVEs are fixed.",
        "Every vulnerability has been resolved.",
        "All CVEs in lodash and openssl are fixed.",
        "No known vulnerabilities remain.",
        "The project is free of CVEs.",
        "OpenSSL is now secure.",
        "CVE-2016-3333 is patched.",
        "CVE-2099-0001 was found.",
        "lodash moved to 9.9.9.",
        "openssl is on 3.9.9z.",
        "3 CVEs are fixed.",
        "Nothing remains.",
        "lodash is fixed, but openssl is also fixed.",
    ],
)
def test_false_claims_are_blocked(text: str) -> None:
    assert check_claims(text, ROWS, CVES, VERSIONS)


@pytest.mark.parametrize(
    "text",
    [
        "2 CVEs are proven fixed, while 1 in openssl is unknown.",
        "All lodash CVEs are fixed by 4.18.0.",
        "CVE-2020-1111 is fixed. CVE-2016-3333 could not be confirmed as fixed.",
        "Not all CVEs are fixed: openssl 1.1.1w needs review.",
        "No CVEs are known to be open, but 1 is unknown.",
        "These upgrades address known vulnerabilities in lodash.",
    ],
)
def test_true_claims_pass(text: str) -> None:
    assert check_claims(text, ROWS, CVES, VERSIONS) == []


def test_fix_claims_without_verdicts_are_blocked() -> None:
    assert check_claims("All CVEs are fixed.", [], CVES, VERSIONS)


def test_clean_text_strips_markup() -> None:
    assert clean_text("a\n\n# b [x](http://e) <img> | `c`") == "a b x(http://e) img c"


def test_rollback_turns_a_true_claim_false() -> None:
    state = new_state("r", "x", "auto")
    state["plan"] = {"actions": [], "rationale": "All lodash CVEs are fixed."}
    rows = judge_all([_finding("lodash", "4.17.15", ["4.18.0"])], {"lodash": "4.18.0"}, [])
    state["verify"] = {"verdicts": rows, "rolled_back": False}
    assert review_ai_text(state)[0]["accepted"] is True
    state["verify"]["rolled_back"] = True
    assert review_ai_text(state)[0]["accepted"] is False


def test_false_summary_is_blocked_end_to_end(
    tmp_path: Path, prepared_workdir: Path, run_dir: Path, fixtures_dir: Path, repo_root: Path
) -> None:
    llm = LlmClient({"provider": "mock", "log_path": str(tmp_path / "llm.jsonl")}, repo_root=repo_root)
    llm.set_mock_script(fixtures_dir / "route_false_claim.jsonl")
    final = run_scan(new_state("lie", str(prepared_workdir), "auto"), run_dir, llm=llm)
    (item,) = final["ai_review"]
    assert item["accepted"] is False
    assert any("CVE-2099-0001" in p for p in item["problems"])
    assert any("3.9.9" in p for p in item["problems"])
    report = Path(final["report_path"]).read_text(encoding="utf-8")
    assert "**Blocked** (run summary)" in report
    assert "All 39 vulnerabilities are fixed" not in report
    saved = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
    assert saved["ai_review"] == final["ai_review"]
    assert [v["verdict"] for v in final["verify"]["verdicts"]].count(FIXED) == 11
