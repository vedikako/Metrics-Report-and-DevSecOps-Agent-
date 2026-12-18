"""Allowlist, bind address, request guards, upload rules, path traversal, secrets."""

from __future__ import annotations

import io
import re
from pathlib import Path

import pytest
from flask import Flask

from conftest import H
from webapp import runners
from webapp.runners import CommandNotAllowed, check_argv
from webapp.settings import MAX_UPLOAD_BYTES

SRC = Path(__file__).resolve().parents[1] / "src" / "webapp"


# ------------------------------------------------------------- allowlist


def _rejected(settings, argv):
    with pytest.raises(CommandNotAllowed):
        check_argv(settings, argv)


def test_allowlist_accepts_only_fixed_shapes(settings, tmp_path):
    settings.metricsctl = settings.metricsctl or tmp_path / "metricsctl"
    m, py = str(settings.metricsctl), settings.python
    sess = settings.sessions_dir
    run_dir = settings.runs_dir / "web-x"

    # accepted
    check_argv(settings, [m])
    check_argv(settings, [m, "replay", "--csv", str(settings.demo_csv), "--out", str(sess / "a")])
    check_argv(settings, [m, "analyze", "--session", str(sess / "a")])
    check_argv(settings, [py, "-m", "secagent", "agents"])
    runners.secagent_run(settings, "vulnerable-app", "auto", run_dir, "route_order_fix")
    runners.secagent_run(settings, "repo-fail-tests", "prompt", run_dir, None)

    # other programs and other subcommands
    _rejected(settings, ["cmd", "/c", "dir"])
    _rejected(settings, ["sh", "-c", "echo hi"])
    _rejected(settings, ["powershell", "-Command", "Get-ChildItem"])
    _rejected(settings, [py, "-c", "print(1)"])
    _rejected(settings, [py, "-m", "pip", "install", "x"])
    _rejected(settings, [py, "-m", "secagent", "prepare"])
    _rejected(settings, [py, "-m", "secagent", "agents", "--extra"])
    _rejected(settings, [m, "probe"])
    _rejected(settings, [])
    _rejected(settings, "metricsctl replay")  # a command string is never accepted

    # replay inputs and outputs are confined
    secret = str(settings.repo_root / "config" / "llm.json")
    _rejected(settings, [m, "replay", "--csv", secret, "--out", str(sess / "a")])
    _rejected(settings, [m, "replay", "--csv", str(settings.demo_csv), "--out", str(tmp_path / "elsewhere")])
    _rejected(settings, [m, "replay", "--csv", str(settings.demo_csv), "--out", str(sess / ".." / "x")])
    _rejected(settings, [m, "replay", "--csv", str(settings.demo_csv), "--out", str(sess / "a"), "--map", secret])
    _rejected(settings, [m, "replay", "--csv", str(settings.demo_csv), "--out", str(sess / "a"), "--evil", "1"])
    _rejected(settings, [m, "analyze", "--session", str(settings.repo_root)])

    # secagent run is confined to the fixed samples, modes, fixtures and runs/
    base = [py, "-m", "secagent", "run", "--mode", "auto", "--run-dir", str(run_dir)]
    _rejected(settings, base + ["--prepare", str(settings.repo_root)])
    _rejected(settings, [py, "-m", "secagent", "run", "--prepare", str(settings.samples["vulnerable-app"]),
                         "--mode", "ci", "--run-dir", str(run_dir)])
    _rejected(settings, [py, "-m", "secagent", "run", "--prepare", str(settings.samples["vulnerable-app"]),
                         "--mode", "auto", "--run-dir", str(settings.runs_dir)])
    _rejected(settings, [py, "-m", "secagent", "run", "--prepare", str(settings.samples["vulnerable-app"]),
                         "--mode", "auto", "--run-dir", str(tmp_path / "x")])
    _rejected(settings, [py, "-m", "secagent", "run", "--repo", str(settings.repo_root),
                         "--mode", "auto", "--run-dir", str(run_dir)])
    _rejected(settings, [py, "-m", "secagent", "run", "--prepare", str(settings.samples["vulnerable-app"]),
                         "--mode", "auto", "--run-dir", str(run_dir), "--mock-script", secret])
    _rejected(settings, [py, "-m", "secagent", "run", "--prepare", str(settings.samples["vulnerable-app"]),
                         "--mode", "auto", "--run-dir", str(run_dir), "--osv", "1"])
    with pytest.raises(CommandNotAllowed):
        runners.secagent_run(settings, "../..", "auto", run_dir, None)
    with pytest.raises(CommandNotAllowed):
        runners.secagent_run(settings, "vulnerable-app", "auto", run_dir, "route_unknown_agent")

    # git: read-only diff inside runs/<id>/workdir only
    sha = "a" * 40
    wd = str(run_dir / "workdir")
    runners.git_diff(settings, run_dir / "workdir", sha, sha)
    _rejected(settings, ["git", "--no-pager", "-C", wd, "push", "--no-color", "--no-ext-diff", "--no-textconv", sha, sha])
    _rejected(settings, ["git", "--no-pager", "-C", str(settings.repo_root), "diff", "--no-color", "--no-ext-diff", "--no-textconv", sha, sha])
    _rejected(settings, ["git", "--no-pager", "-C", wd, "diff", "--no-color", "--no-ext-diff", "--no-textconv", "HEAD", sha])

    # control characters never pass
    _rejected(settings, [m, "replay", "--csv", str(settings.demo_csv) + "\nx", "--out", str(sess / "a")])


def test_live_target_validation():
    ok = ["1234", "python.exe", "Code", "my-app_2"]
    bad = ["", "a b", "x;rm", "../x", "a\nquit", "-x", "a" * 65, "$(x)", "x|y"]
    for t in ok:
        assert runners.LIVE_TARGET_RE.match(t), t
    for t in bad:
        assert not runners.LIVE_TARGET_RE.match(t), t


def test_no_shell_true_in_webapp_source():
    for py in SRC.rglob("*.py"):
        text = py.read_text(encoding="utf-8")
        assert not re.search(r"shell\s*=\s*True", text), py
        assert "os.system" not in text and "os.popen" not in text, py


def test_main_binds_loopback_only(monkeypatch, capsys):
    from webapp import __main__ as entry

    seen = {}
    apps = []

    def fake_run(self, **kw):
        seen.update(kw)
        apps.append(self)

    monkeypatch.setattr(Flask, "run", fake_run)
    entry.main(["--port", "5055"])
    assert seen["host"] == "127.0.0.1"
    assert seen["port"] == 5055
    assert seen["debug"] is False
    out = capsys.readouterr().out
    assert "listening on 127.0.0.1:5055 only" in out
    assert "http://127.0.0.1:5055" in out
    # The Host check follows the chosen port.
    c = apps[0].test_client()
    assert c.get("/metrics", base_url="http://127.0.0.1:5055").status_code == 200
    assert c.get("/metrics", base_url="http://127.0.0.1:5000").status_code == 403
    with pytest.raises(SystemExit):
        entry.main(["--host", "0.0.0.0"])


def test_api_rejects_unknown_choices(client):
    for data in (
        {"sample": "../../", "mode": "auto", "router": "route_order_fix"},
        {"sample": "vulnerable-app", "mode": "ci", "router": "route_order_fix"},
        {"sample": "vulnerable-app", "mode": "auto", "router": "rm -rf /"},
        {"sample": "C:\\Windows", "mode": "auto", "router": "llm"},
    ):
        r = client.post("/api/secagent/run", headers=H, data=data)
        assert r.status_code == 400, data


def test_post_needs_header_and_loopback_host(client):
    assert client.post("/api/metrics/demo").status_code == 403
    assert client.get("/metrics", headers={"Host": "evil.example"}).status_code == 403
    assert client.get("/metrics", headers={"Host": "127.0.0.1:5000"}).status_code == 200


# ------------------------------------------------------------- uploads


def _upload(client, name, data, extra=None):
    payload = {"csv": (io.BytesIO(data), name)}
    if extra:
        payload.update(extra)
    return client.post("/api/metrics/upload", headers=H, data=payload, content_type="multipart/form-data")


def test_upload_rejects_non_csv(client, settings):
    assert _upload(client, "evil.exe", b"MZ\x00\x00").status_code == 400
    assert _upload(client, "notes.txt", b"a,b\n1,2\n").status_code == 400
    assert _upload(client, "binary.csv", b"a,b\x00\x01\n").status_code == 400
    assert _upload(client, "noheader.csv", b"just text\n").status_code == 400
    r = _upload(client, "ok.csv", b"a,b\n1,2\n", {"map": (io.BytesIO(b"not json"), "m.json")})
    assert r.status_code == 400
    r = _upload(client, "ok.csv", b"a,b\n1,2\n", {"map": (io.BytesIO(b"{}"), "m.yaml")})
    assert r.status_code == 400
    assert not settings.uploads_dir.exists() or not any(settings.uploads_dir.iterdir())


def test_upload_size_limit(client, settings):
    big = b"a,b\n" + b"1,2\n" * (MAX_UPLOAD_BYTES // 4)  # just over 20 MB
    assert len(big) > MAX_UPLOAD_BYTES
    r = _upload(client, "big.csv", big)
    assert r.status_code == 413
    huge = b"a,b\n" + b"x" * (MAX_UPLOAD_BYTES + 2 * 1024 * 1024)  # over the request cap
    r = _upload(client, "huge.csv", huge)
    assert r.status_code == 413
    assert not settings.uploads_dir.exists() or not any(settings.uploads_dir.iterdir())


def test_upload_saved_under_generated_name(client, settings, needs_metricsctl):
    data = settings.demo_csv.read_bytes()
    r = _upload(client, "../../../config/evil.csv", data)
    assert r.status_code == 200, r.get_json()
    saved = list(settings.uploads_dir.iterdir())
    assert len(saved) == 1 and re.match(r"^upload-\d{8}T\d{6}Z-[0-9a-f]{6}\.csv$", saved[0].name)
    assert not (settings.repo_root / "config" / "evil.csv").exists()
    session = r.get_json()["session"]
    assert (settings.sessions_dir / session / "anomalies.json").is_file()


# ------------------------------------------------------------- path traversal


@pytest.mark.parametrize(
    "url",
    [
        "/files/sessions/../config/llm.json",
        "/files/sessions/..%2fconfig/llm.json",
        "/files/sessions/..%2f..%2fconfig/llm.json.example",
        "/files/sessions/ok/..%2f..%2f..%2fREADME.md",
        "/files/sessions/ok/..%5c..%5cREADME.md",
        "/files/sessions/%2e%2e/report.html",
        "/files/sessions/ok/meta.json%00.html",
        "/files/sessions/ok/secret.txt",
        "/files/runs/../sessions/ok/report.html",
        "/files/runs/%2e%2e/state.json",
        "/files/runs/r1/workdir",
        "/files/runs/r1/..%2f..%2fconfig%2fllm.json.example",
        "/api/sessions/..%2f..",
        "/api/sessions/..",
        "/api/secagent/runs/..%2f..",
        "/api/secagent/runs/%2e%2e",
    ],
)
def test_path_traversal_rejected(client, settings, url):
    ok = settings.sessions_dir / "ok"
    ok.mkdir(parents=True)
    (ok / "report.html").write_text("<p>ok</p>", encoding="utf-8")
    (ok / "secret.txt").write_text("nope", encoding="utf-8")
    (settings.runs_dir / "r1" / "workdir").mkdir(parents=True)
    (settings.runs_dir / "r1" / "state.json").write_text("{}", encoding="utf-8")
    r = client.get(url)
    assert r.status_code in (400, 404), (url, r.status_code)
    assert b"api_key" not in r.data


def test_allowed_report_file_is_served_sandboxed(client, settings):
    ok = settings.sessions_dir / "ok"
    ok.mkdir(parents=True)
    (ok / "report.html").write_text("<p>ok</p>", encoding="utf-8")
    r = client.get("/files/sessions/ok/report.html")
    assert r.status_code == 200
    assert "sandbox" in r.headers["Content-Security-Policy"]


# ------------------------------------------------------------- secrets


def test_status_and_llm_test_never_show_secrets(client, monkeypatch):
    secret = "sk-webapp-test-secret-0123456789"
    monkeypatch.setenv("LLM_API_KEY", secret)
    s = client.get("/api/status")
    assert s.status_code == 200
    body = s.get_json()
    assert body["provider"] == "mock"
    assert set(body) <= {
        "ok", "provider", "model", "config_file", "env_override",
        "endpoint_answers", "metricsctl_found", "live_supported",
    }
    t = client.post("/api/llm/test", headers=H)
    assert t.get_json()["ok"] is True and t.get_json()["mock"] is True
    for r in (s, t):
        assert secret.encode() not in r.data
        assert b"base_url" not in r.data and b"api_key" not in r.data
