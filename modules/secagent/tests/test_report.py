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
