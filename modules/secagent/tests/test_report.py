"""Report grounding and fixed cache-rescan sentence."""

from __future__ import annotations

from pathlib import Path

from secagent.agents.report import CACHE_RESCAN_SENTENCE, render_report, run as report_run
from secagent.state import new_state


def test_report_starts_with_fixed_sentence_and_only_state_cves(tmp_path: Path) -> None:
    state = new_state("r1", str(tmp_path), "auto")
    state["sbom"] = {
        "components": [
            {"name": "requests", "version": "2.19.1", "ecosystem": "PyPI"},
        ]
    }
    state["vulnerabilities"] = {
        "findings": [
            {
                "name": "requests",
                "version": "2.19.1",
                "cve": "CVE-2018-18074",
                "purl": "pkg:pypi/requests@2.19.1",
            }
        ]
    }
    state["licenses"] = {
        "results": [{"name": "gnureadline", "license": "GPL-3.0", "verdict": "deny"}]
    }
    body = render_report(state)
    assert body.startswith(CACHE_RESCAN_SENTENCE)
    assert "CVE-2018-18074" in body
    assert "CVE-9999-0000" not in body
    # Inject a fake CVE into the rendered path by ensuring render ignores unknowns:
    # even if we manually craft markdown elsewhere, render_report only lists state CVEs.
    assert body.count("CVE-") == 1

    patch = report_run(state, {"run_dir": str(tmp_path)})
    report_path = Path(patch["report_path"])
    text = report_path.read_text(encoding="utf-8")
    assert text.startswith(CACHE_RESCAN_SENTENCE)
    assert "CVE-2018-18074" in text
    assert "GPL-3.0" in text


def test_report_wording_rollback_and_success() -> None:
    """Rollback lists the original CVEs. Only a clean run may claim none and a merge."""
    base = {
        "run_id": "r1",
        "repo": "runs/r1/workdir",
        "mode": "auto",
        "sbom": {
            "components": [
                {"name": "requests", "version": "2.19.1", "ecosystem": "PyPI", "manifest": "requirements.txt"}
            ]
        },
        "vulnerabilities": {
            "findings": [
                {"name": "requests", "version": "2.19.1", "cve": "CVE-2018-18074"},
                {"name": "openssl", "version": "1.0.1f", "cve": "CVE-2016-0800"},
            ]
        },
        "plan": {
            "actions": [
                {
                    "manifest": "requirements.txt",
                    "package": "requests",
                    "from": "2.19.1",
                    "to": "2.32.4",
                    "cves": ["CVE-2018-18074"],
                }
            ]
        },
        "upgrade": {"branch": "secagent/r1", "files": ["requirements.txt"]},
    }
    failed = {
        **base,
        "verify": {
            "tests_passed": False,
            "remaining_cves": [],
            "rolled_back": True,
            "verification": "cache-rescan",
        },
    }
    body = render_report(failed)
    assert (
        "The change was rolled back because tests failed. "
        "The original versions are restored and the vulnerabilities listed above are still present. "
        "No branch needs merging."
    ) in body
    assert "remaining CVEs: CVE-2018-18074, CVE-2016-0800" in body
    assert "remaining CVEs: none" not in body
    assert "a human must review and merge" not in body

    remained = {
        **base,
        "verify": {
            "tests_passed": True,
            "remaining_cves": ["CVE-2018-18074"],
            "rolled_back": True,
            "verification": "cache-rescan",
        },
    }
    stayed = render_report(remained)
    assert (
        "The change was rolled back because CVEs remained. "
        "The original versions are restored and the vulnerabilities listed above are still present. "
        "No branch needs merging."
    ) in stayed
    assert "remaining CVEs: none" not in stayed
    assert "a human must review and merge" not in stayed
    assert "CVE-2018-18074" in stayed and "CVE-2016-0800" in stayed

    clean = {
        **base,
        "verify": {
            "tests_passed": True,
            "remaining_cves": [],
            "rolled_back": False,
            "verification": "cache-rescan",
        },
    }
    assert "remaining CVEs: none" not in render_report(clean)  # no evidence was recorded

    def with_verdicts(*verdicts: str) -> dict:
        rows = [
            {"cve": f"CVE-2018-{i}", "package": "requests", "from": "2.19.1", "to": "2.32.4",
             "verdict": v, "evidence": "e"}
            for i, v in enumerate(verdicts)
        ]
        return {**clean, "verify": {**clean["verify"], "verdicts": rows}}

    partly = render_report(with_verdicts("FIXED", "UNKNOWN"))
    assert "remaining CVEs: none" not in partly
    assert "1 proven fixed, 1 unknown" in partly
    ok = render_report(with_verdicts("FIXED", "FIXED"))
    assert "remaining CVEs: none" in ok
    assert "a human must review and merge" in ok
    assert "The change was rolled back because" not in ok
    assert "No branch needs merging." not in ok
