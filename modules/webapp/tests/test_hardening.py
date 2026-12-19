"""Host/Origin checks, report CSP, upload content rules, process-tree timeouts,
the single live capture, and the git diff environment."""

from __future__ import annotations

import io
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from conftest import BASE, H, wait_run
from webapp import files, runners
from webapp.jobs import LiveCapture, SecagentJob
from webapp.proc import ProcessTimeout, TreeProcess, run_tree

REPO = Path(__file__).resolve().parents[3]
REPORT_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:"


# ------------------------------------------------------------- Host / Origin


@pytest.mark.parametrize(
    "host",
    [
        "localhost",  # no port
        "127.0.0.1",
        "127.0.0.1:5001",
        "localhost:80",
        "evil.example:5000",
        "127.0.0.1.evil.example:5000",
        "localhost.evil.example:5000",
        "[::1]:5000",
        "0.0.0.0:5000",
        "",
    ],
)
def test_bad_host_is_403(client, host):
    r = client.get("/metrics", headers={"Host": host})
    assert r.status_code == 403
    r = client.post("/api/metrics/demo", headers={**H, "Host": host})
    assert r.status_code == 403


@pytest.mark.parametrize("host", ["127.0.0.1:5000", "localhost:5000", "LOCALHOST:5000"])
def test_loopback_host_with_port_is_allowed(client, host):
    assert client.get("/metrics", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize(
    "origin",
    [
        "http://evil.example",
        "null",
        "http://127.0.0.1:5001",
        "https://127.0.0.1:5000",
        "http://localhost:5000",  # same machine, different origin than Host 127.0.0.1:5000
        "",
    ],
)
def test_cross_origin_post_is_403(client, origin):
    data = {"sample": "nope", "mode": "auto", "router": "llm"}
    r = client.post("/api/secagent/run", headers={**H, "Origin": origin}, data=data)
    assert r.status_code == 403
    assert "cross-origin" in r.get_json()["error"]


def test_same_origin_or_absent_origin_post_passes_guard(client):
    data = {"sample": "nope", "mode": "auto", "router": "llm"}
    # 400 comes from input validation, i.e. the guard let the request through.
    assert client.post("/api/secagent/run", headers={**H, "Origin": BASE}, data=data).status_code == 400
    assert client.post("/api/secagent/run", headers=H, data=data).status_code == 400
    r = client.post(
        "/api/secagent/run",
        headers={**H, "Host": "localhost:5000", "Origin": "http://localhost:5000"},
        data=data,
    )
    assert r.status_code == 400


def test_get_with_foreign_origin_is_still_readable_only_by_cors_rules(client):
    # GETs change nothing; the browser's same-origin policy keeps the response
    # from a foreign page because we send no CORS headers.
    r = client.get("/api/status", headers={"Origin": "http://evil.example"})
    assert r.status_code == 200
    assert "Access-Control-Allow-Origin" not in r.headers


# ------------------------------------------------------------- report.html


def test_report_html_csp_header_and_sandboxed_iframe(client, settings):
    ok = settings.sessions_dir / "ok"
    ok.mkdir(parents=True)
    (ok / "report.html").write_text("<p>ok</p>", encoding="utf-8")
    r = client.get("/files/sessions/ok/report.html")
    assert r.status_code == 200
    assert r.headers["Content-Security-Policy"] == REPORT_CSP
    assert r.headers["Content-Type"].startswith("text/html")
    assert r.headers["X-Content-Type-Options"] == "nosniff"

    page = client.get("/metrics").get_data(as_text=True)
    tag = page[page.index('<iframe id="report-frame"'):]
    tag = tag[: tag.index(">") + 1]
    assert 'sandbox=""' in tag
    assert "allow-scripts" not in tag and "allow-same-origin" not in tag

    # Other pages keep their own CSP and refuse framing by other sites.
    m = client.get("/metrics")
    assert m.headers["Content-Security-Policy"] != REPORT_CSP
    assert m.headers["X-Frame-Options"] == "SAMEORIGIN"


# ------------------------------------------------------------- uploads by content


def _upload(client, name, data, extra=None):
    payload = {"csv": (io.BytesIO(data), name)}
    if extra:
        payload.update(extra)
    return client.post("/api/metrics/upload", headers=H, data=payload, content_type="multipart/form-data")


@pytest.mark.parametrize(
    "data, why",
    [
        (b"", "empty"),
        (b"a,b\n1,2\n" + b"x" * 10000 + b"\x00", "NUL"),  # NUL far past the first 4 KB
        (b"name,value\n\xff\xfe,1\n", "UTF-8"),
        (b"caf\xe9,b\n", "UTF-8"),  # Latin-1, not UTF-8
        (b"1,2,3\n4,5,6\n", "header"),
        (b"a,,b\n1,2,3\n", "header"),
        (b"onlyonecolumn\n1\n", "header"),
        (b"\na,b\n1,2\n", "header"),
    ],
)
def test_csv_content_rejected(client, settings, data, why):
    r = _upload(client, "x.csv", data)
    assert r.status_code == 400
    assert why.lower() in r.get_json()["error"].lower()
    assert not settings.uploads_dir.exists() or not any(settings.uploads_dir.iterdir())


@pytest.mark.parametrize(
    "data, why",
    [
        (b"[1, 2]", "JSON object"),
        (b'"text"', "JSON object"),
        (b"null", "JSON object"),
        (b'{"a": ', "not valid JSON"),
        (b'{"a": "\xff"}', "UTF-8"),
    ],
)
def test_map_must_be_json_object(client, settings, data, why):
    r = _upload(client, "ok.csv", b"a,b\n1,2\n", {"map": (io.BytesIO(data), "m.json")})
    assert r.status_code == 400
    assert why.lower() in r.get_json()["error"].lower()
    assert not settings.uploads_dir.exists() or not any(settings.uploads_dir.iterdir())


def test_real_csvs_pass_content_checks():
    paths = [REPO / "modules/metrics/data/demo.csv", *sorted((REPO / "tests/fixtures").glob("*.csv"))]
    assert len(paths) >= 2
    for p in paths:
        assert files.csv_problem(p.read_bytes()) is None, p
    assert files.csv_problem("﻿ts,cpu\n1,2\n".encode("utf-8")) is None  # BOM is fine
    assert files.csv_problem(b'"ts","cpu"\r\n1,2\r\n') is None
    assert files.map_problem((REPO / "config/replay-map.example.json").read_bytes()) is None


# ------------------------------------------------------------- process trees

# The child starts a grandchild that appends to a file every 50 ms, then sleeps.
_TREE_SCRIPT = textwrap.dedent(
    """
    import subprocess, sys, time
    beat = "import sys, time\\nwhile True:\\n    open(sys.argv[1], 'a').write('x')\\n    time.sleep(0.05)"
    subprocess.Popen([sys.executable, "-c", beat, sys.argv[1]])
    time.sleep(120)
    """
)


def _wait_for_heartbeat(path: Path, timeout: float = 15) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.stat().st_size > 2:
            return
        time.sleep(0.05)
    raise AssertionError("grandchild did not start")


def _assert_heartbeat_stopped(path: Path) -> None:
    time.sleep(0.5)  # let any in-flight write land
    before = path.stat().st_size
    time.sleep(0.6)
    assert path.stat().st_size == before, "grandchild is still running"


def test_timeout_kills_child_and_grandchild(tmp_path):
    beat = tmp_path / "beat.txt"
    argv = [sys.executable, "-c", _TREE_SCRIPT, str(beat)]
    started = time.monotonic()
    with pytest.raises(ProcessTimeout) as info:
        run_tree(argv, cwd=str(tmp_path), env=runners.child_env(), timeout=4)
    assert time.monotonic() - started < 30
    assert "timed out after 4 s" in str(info.value)
    assert "child processes were stopped" in str(info.value)
    _wait_for_heartbeat(beat, timeout=0.1)  # it did start before the timeout
    _assert_heartbeat_stopped(beat)


def test_secagent_job_watchdog_kills_tree(tmp_path):
    beat = tmp_path / "beat.txt"
    proc = TreeProcess(
        [sys.executable, "-c", _TREE_SCRIPT, str(beat)],
        cwd=str(tmp_path),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    _wait_for_heartbeat(beat)
    job = SecagentJob("web-test", proc, timeout=1)
    job.wait(timeout=30)
    assert job.timed_out
    assert not job.running
    assert any("timed out after 1 s" in l for l in job.reader.lines)
    _assert_heartbeat_stopped(beat)


def test_tree_process_refuses_shell():
    with pytest.raises(ValueError):
        TreeProcess("echo hi", shell=True)


def test_api_reports_timeout_clearly(client, settings, monkeypatch, tmp_path):
    settings.metricsctl = settings.metricsctl or tmp_path / "metricsctl"

    def fake_run_checked(s, argv, **kw):
        runners.check_argv(s, argv)
        raise ProcessTimeout("metricsctl replay", kw.get("timeout", 0))

    monkeypatch.setattr(runners, "run_checked", fake_run_checked)
    r = client.post("/api/metrics/demo", headers=H)
    assert r.status_code == 504
    body = r.get_json()
    assert body["ok"] is False
    assert body["error"] == (
        "metricsctl replay timed out after 300 s; it and its child processes were stopped"
    )


# ------------------------------------------------------------- live capture


class _AliveProc:
    def poll(self):
        return None


def test_only_one_live_capture(app, client, monkeypatch):
    monkeypatch.setattr(LiveCapture, "supported", staticmethod(lambda: True))
    live: LiveCapture = app.extensions["webapp_live"]

    live.proc = _AliveProc()  # a capture is running
    r = client.post("/api/live/start", headers=H, data={"target": "1234"})
    assert r.status_code == 400 and "already running" in r.get_json()["message"]
    live.proc = None

    assert live._lock.acquire(blocking=False)  # another request is mid start/stop
    try:
        r = client.post("/api/live/start", headers=H, data={"target": "1234"})
        assert r.status_code == 400 and "already starting" in r.get_json()["message"]
    finally:
        live._lock.release()


# Like the real metricsctl, the prompt has no newline, so it is glued to the
# front of the next line of output.
_FAKE_METRICSCTL = """
import os, sys
session = sys.argv[1]
print("metricsctl: start [process-name-or-pid], status, stop. Ctrl+C stops capture.", flush=True)
while True:
    print("metrics> ", end="", flush=True)
    line = sys.stdin.readline().strip()
    if line == "start nope":
        print("process not found: nope", flush=True)
    elif line.startswith("start"):
        print("capturing sessions/x every 1000 ms", flush=True)
    elif line == "stop":
        os.makedirs(session, exist_ok=True)
        print("wrote " + session, flush=True)
    else:
        break
"""


def test_live_capture_reads_output_behind_the_prompt(app, client, settings, monkeypatch):
    monkeypatch.setattr(LiveCapture, "supported", staticmethod(lambda: True))
    monkeypatch.setattr(runners, "metrics_live", lambda s: ["metricsctl"])
    session = settings.sessions_dir / "20260101T000000Z"

    def fake(s, argv, *, cwd, env=None):
        return TreeProcess(
            [sys.executable, "-c", _FAKE_METRICSCTL, str(session)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )

    monkeypatch.setattr(runners, "popen_checked", fake)

    r = client.post("/api/live/start", headers=H, data={"target": "1234"}).get_json()
    assert r["ok"], r
    assert "capturing sessions/x every 1000 ms" in r["output"]
    r = client.post("/api/live/stop", headers=H).get_json()
    assert r["ok"] and r["session"] == session.name, r

    r = client.post("/api/live/start", headers=H, data={"target": "nope"}).get_json()
    assert not r["ok"]
    assert r["message"] == "process not found: nope"


def test_live_target_is_validated_before_starting(app, client, monkeypatch):
    monkeypatch.setattr(LiveCapture, "supported", staticmethod(lambda: True))
    r = client.post("/api/live/start", headers=H, data={"target": "x; stop\nquit"})
    assert r.status_code == 400
    assert app.extensions["webapp_live"].proc is None


# ------------------------------------------------------------- git diff env


def test_git_env_has_no_pager_or_external_diff(monkeypatch):
    monkeypatch.setenv("GIT_EXTERNAL_DIFF", "evil-diff")
    monkeypatch.setenv("GIT_PAGER", "less")
    env = runners.git_env()
    assert "GIT_EXTERNAL_DIFF" not in env
    assert env["GIT_PAGER"] == "cat"


def test_branch_diff_runs_with_git_env(client, settings, monkeypatch, tmp_path):
    marker = tmp_path / "ext-diff-ran.txt"
    script = tmp_path / "extdiff.py"
    script.write_text(f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8")
    monkeypatch.setenv("GIT_EXTERNAL_DIFF", f"{sys.executable} {script}")
    monkeypatch.setenv("GIT_PAGER", "false")

    seen = []
    real = runners.run_checked

    def spy(s, argv, **kw):
        if argv[0] == "git":
            seen.append(kw.get("env") or {})
        return real(s, argv, **kw)

    monkeypatch.setattr(runners, "run_checked", spy)
    r = client.post(
        "/api/secagent/run", headers=H,
        data={"sample": "vulnerable-app", "mode": "auto", "router": "route_order_fix"},
    )
    st = wait_run(client, r.get_json()["run_id"])
    assert "+requests==2.33.0" in st["diff"]
    assert seen, "git diff was not run"
    for env in seen:
        assert "GIT_EXTERNAL_DIFF" not in env
        assert env["GIT_PAGER"] == "cat"
    assert not marker.exists()
