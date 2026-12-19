"""Demo replay and secagent runs end to end with the mock provider."""

from __future__ import annotations

from conftest import H, wait_run


def test_pages_render(client):
    for url in ("/", "/guide", "/metrics", "/secagent", "/how-it-works"):
        r = client.get(url)
        assert r.status_code == 200, url
        assert b"Verification is a re-scan" in r.data  # limits banner on every page
    assert b"How this project works" in client.get("/how-it-works").data


def test_demo_replay_shows_three_anomalies(client, settings, needs_metricsctl):
    r = client.post("/api/metrics/demo", headers=H, data={"explanations": "mock"})
    assert r.status_code == 200, r.get_json()
    name = r.get_json()["session"]

    listed = [s["name"] for s in client.get("/api/sessions").get_json()["sessions"]]
    assert name in listed

    d = client.get(f"/api/sessions/{name}").get_json()
    rows = d["anomalies"]
    assert len(rows) == 3
    assert [a["id"] for a in rows] == ["A001", "A002", "A003"]
    assert [a["method"] for a in rows] == ["leak", "spike", "error_burst"]
    assert [a["metric"] for a in rows] == ["mem_rss_bytes", "net_rx_bps", "net_errors_drops"]
    assert all(isinstance(a["score"], (int, float)) and a["evidence"] for a in rows)
    assert d["explanations"] == "mock"
    assert d["meta"]["input_file"] == "demo.csv"

    html = client.get(f"/files/sessions/{name}/report.html")
    assert html.status_code == 200 and b"A001" in html.data
    assert b"mock provider, not an LLM" in client.get(f"/files/sessions/{name}/report.md").data


def _start(client, sample, mode="auto", router="route_order_fix"):
    r = client.post("/api/secagent/run", headers=H, data={"sample": sample, "mode": mode, "router": router})
    assert r.status_code == 200, r.get_json()
    return r.get_json()["run_id"]


def test_secagent_happy_path(client, settings):
    run_id = _start(client, "vulnerable-app")
    st = wait_run(client, run_id)
    assert st["returncode"] == 0, st["output"]
    assert [t["agent"] for t in st["timeline"]] == [
        "sbom", "vuln", "license", "remediate", "upgrade", "verify", "report"
    ]
    assert all(t["reason"] for t in st["timeline"])
    assert st["rolled_back"] is False and st["degraded"] is False
    assert st["branch"] == f"secagent/{run_id}"
    assert "+requests==2.33.0" in st["diff"]
    assert "+3.5.10" in st["diff"]
    assert '"lodash": "4.18.0"' in st["diff"]
    assert st["report_html"].startswith(
        "<p>Verification re-scanned the updated manifest pins against the local vulnerability cache."
    )
    assert "remaining CVEs: 11 proven fixed, 28 unknown" in st["report_html"]
    verdicts = [v["verdict"] for v in st["verdicts"]]
    assert (verdicts.count("FIXED"), verdicts.count("UNKNOWN"), len(verdicts)) == (11, 28, 39)
    assert all(v["evidence"] for v in st["verdicts"])
    assert {a["package"]: a["breaking_risk"] for a in st["plan"]}["openssl"] == "likely"
    assert st["ai_review"] == []
    # The run used only the prepared copy under runs/<id>/workdir.
    assert (settings.runs_dir / run_id / "workdir" / ".git").exists()
    listed = [r["id"] for r in client.get("/api/secagent/runs").get_json()["runs"]]
    assert run_id in listed


def test_secagent_blocks_a_false_ai_claim(client):
    run_id = _start(client, "vulnerable-app", router="route_false_claim")
    st = wait_run(client, run_id)
    (item,) = st["ai_review"]
    assert item["accepted"] is False and item["problems"]
    assert "All 39 vulnerabilities are fixed" in item["text"]
    assert "All 39 vulnerabilities are fixed" not in st["report_html"]
    assert "Blocked" in st["report_html"]


def test_secagent_failing_project_rolls_back(client):
    run_id = _start(client, "repo-fail-tests", router="route_order_fix_alt")
    st = wait_run(client, run_id)
    assert st["rolled_back"] is True
    assert st["tests_passed"] is False
    assert "remaining CVEs: none" not in st["report_html"]


def test_secagent_prompt_mode_approve(client):
    run_id = _start(client, "vulnerable-app", mode="prompt")
    seen = {"asked": False}

    def approve(st):
        if st["awaiting_approval"] and not seen["asked"]:
            seen["asked"] = True
            assert st["plan"], "plan should be visible while waiting"
            r = client.post(f"/api/secagent/runs/{run_id}/approve", headers=H, data={"decision": "approve"})
            assert r.status_code == 200

    st = wait_run(client, run_id, on_poll=approve)
    assert seen["asked"]
    assert st["decision"] == "approved"
    assert "upgrade" in [t["agent"] for t in st["timeline"]]
    assert "+requests==2.33.0" in st["diff"]


def test_approve_when_not_waiting_is_refused(client):
    run_id = _start(client, "vulnerable-app")
    wait_run(client, run_id)
    r = client.post(f"/api/secagent/runs/{run_id}/approve", headers=H, data={"decision": "approve"})
    assert r.status_code == 409


def test_guide_matches_the_choices_on_the_pages(client):
    guide = client.get("/guide").get_data(as_text=True)
    for name in ("vulnerable-app", "repo-fail-tests", "route_order_fix", "route_false_claim"):
        assert name in guide
        assert name in client.get("/secagent").get_data(as_text=True)
    for page in ("metrics", "secagent"):
        assert f'id="{page}"' in guide
        assert f'href="/guide#{page}"' in client.get(f"/{page}").get_data(as_text=True)
