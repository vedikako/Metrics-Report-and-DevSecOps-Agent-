"""Local web UI for metricsctl and secagent. Binds to 127.0.0.1 only."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from flask import Flask, abort, jsonify, render_template, request, send_file

from webapp import files, markdown, runners
from webapp.jobs import JobTable, LiveCapture, SecagentJob
from webapp.proc import ProcessTimeout

REPLAY_TIMEOUT_S = 300
ANALYZE_TIMEOUT_S = 300
AGENTS_TIMEOUT_S = 60
GIT_TIMEOUT_S = 30
from webapp.settings import MAX_MAP_BYTES, MAX_UPLOAD_BYTES, Settings, default_settings

PACKAGE_DIR = Path(__file__).resolve().parent
PING_SCRIPT = PACKAGE_DIR / "data" / "ping_mock.jsonl"
LOOPBACK_NAMES = ("127.0.0.1", "localhost")
CSRF_HEADER = "X-Webapp"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")

PAGE_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'"
)
# report.html is sandboxed twice: by this header and by the iframe's sandbox
# attribute (no allow-scripts). It is sent without X-Frame-Options: the header
# above already makes it an inert document (no script, no forms, opaque
# origin), so being framed elsewhere exposes nothing. Checked in Edge; the
# Claude desktop app's built-in browser pane shows any network-loaded
# sandboxed iframe blank, so use a normal browser to view it.
REPORT_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:"


def _err(message: str, status: int = 400):
    return jsonify({"ok": False, "error": message}), status


def _metrics_env(explanations: str) -> dict[str, str]:
    env = runners.child_env()
    if explanations == "mock":
        env["LLM_PROVIDER"] = "mock"
    else:
        for key in ("LLM_PROVIDER", "SECAGENT_LLM"):
            if env.get(key) == "mock":
                env.pop(key)
    return env


def _secagent_env(router: str) -> dict[str, str]:
    env = runners.child_env()
    if router == "llm":
        for key in ("LLM_PROVIDER", "SECAGENT_LLM"):
            if env.get(key) == "mock":
                env.pop(key)
    else:
        env["SECAGENT_LLM"] = "mock"
    return env


def _llm_config(settings: Settings) -> dict[str, Any]:
    from secagent.llm import load_llm_config

    return load_llm_config(settings.repo_root)


def _endpoint_answers(base_url: str) -> bool:
    import httpx

    parts = urlsplit(base_url or "")
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return False
    path = parts.path.rstrip("/")
    root = path[:-3] if path.endswith("/v1") else path
    probes = [
        urlunsplit((parts.scheme, parts.netloc, root + "/api/tags", "", "")),
        urlunsplit((parts.scheme, parts.netloc, path + "/models", "", "")),
    ]
    for url in probes:
        try:
            r = httpx.get(url, timeout=2.0)
            if r.status_code == 200:
                return True
        except Exception:  # noqa: BLE001 - any failure means "does not answer"
            continue
    return False


def create_app(settings: Settings | None = None) -> Flask:
    s = settings or default_settings()
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES + MAX_MAP_BYTES + 64 * 1024
    app.config["WEBAPP_SETTINGS"] = s
    jobs = JobTable()
    live = LiveCapture(s)
    app.extensions["webapp_jobs"] = jobs
    app.extensions["webapp_live"] = live

    # ------------------------------------------------------------ guards

    allowed_hosts = {f"{name}:{s.port}" for name in LOOPBACK_NAMES}

    @app.before_request
    def _guard():
        # Host must be exactly 127.0.0.1:<port> or localhost:<port>. This
        # blocks DNS-rebinding pages that reach the server under another name.
        host = (request.headers.get("Host") or "").strip().lower()
        if host not in allowed_hosts:
            return _err("forbidden host", 403)
        if request.method not in SAFE_METHODS:
            # A browser sends Origin on cross-site POSTs; it must be this server.
            origin = request.headers.get("Origin")
            if origin is not None and origin.strip().lower() != f"http://{host}":
                return _err("cross-origin request refused", 403)
            if request.headers.get(CSRF_HEADER) != "1":
                return _err("missing request header", 403)
        return None

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("Content-Security-Policy", PAGE_CSP)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if resp.headers.get("Content-Security-Policy") != REPORT_CSP:
            resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(413)
    def _too_big(_e):
        return _err(f"upload too large (limit {MAX_UPLOAD_BYTES // (1024 * 1024)} MB)", 413)

    @app.errorhandler(ProcessTimeout)
    def _timed_out(e):
        return _err(str(e), 504)

    @app.errorhandler(runners.CommandNotAllowed)
    def _not_allowed(e):
        return _err(f"command not allowed: {e}", 400)

    # ------------------------------------------------------------ pages

    def page(name: str, **kw):
        return render_template(name, live_supported=live.supported(), **kw)

    @app.get("/")
    def index():
        return page("metrics.html", active="metrics")

    @app.get("/metrics")
    def metrics_page():
        return page("metrics.html", active="metrics")

    @app.get("/secagent")
    def secagent_page():
        return page(
            "secagent.html",
            active="secagent",
            samples=list(s.samples),
            mock_scripts=list(s.mock_scripts),
        )

    @app.get("/guide")
    def guide_page():
        return page("guide.html", active="guide")

    @app.get("/how-it-works")
    def explained_page():
        try:
            body = markdown.render(s.explained_doc.read_text(encoding="utf-8"))
        except OSError:
            body = "<p>docs/PROJECT_EXPLAINED.md is missing.</p>"
        return page("explained.html", active="explained", body=body)

    # ------------------------------------------------------------ status

    @app.get("/api/status")
    def status():
        try:
            cfg = _llm_config(s)
        except Exception as exc:  # noqa: BLE001
            return jsonify({"ok": False, "error": f"cannot read LLM config: {type(exc).__name__}"})
        provider = str(cfg.get("provider") or "")
        answers = None
        if provider not in ("mock", "secagent_mock"):
            answers = _endpoint_answers(str(cfg.get("base_url") or ""))
        return jsonify(
            {
                "ok": True,
                "provider": provider,
                "model": str(cfg.get("model") or ""),
                "config_file": (s.repo_root / "config" / "llm.json").is_file(),
                "env_override": bool(os.environ.get("SECAGENT_LLM") or os.environ.get("LLM_PROVIDER")),
                "endpoint_answers": answers,
                "metricsctl_found": s.metricsctl is not None,
                "live_supported": live.supported(),
            }
        )

    @app.post("/api/llm/test")
    def llm_test():
        from secagent.llm import LlmClient, redact

        cfg = dict(_llm_config(s))
        cfg["log_path"] = str(s.sessions_dir / "llm.jsonl")
        provider = str(cfg.get("provider") or "")
        if provider in ("mock", "secagent_mock"):
            cfg["mock_script"] = str(PING_SCRIPT)
        started = time.perf_counter()
        try:
            client = LlmClient(cfg, repo_root=s.repo_root)
            data, err = client.complete_json(
                'webapp-ping\nReply with exactly this JSON object and nothing else: {"ok": true}',
                "ping",
                schema_hint={"ok": None},
            )
        except Exception as exc:  # noqa: BLE001
            data, err = None, f"{type(exc).__name__}: {exc}"
        latency = int((time.perf_counter() - started) * 1000)
        return jsonify(
            {
                "ok": data is not None,
                "provider": provider,
                "model": str(cfg.get("model") or ""),
                "latency_ms": latency,
                "mock": provider in ("mock", "secagent_mock"),
                "error": redact(err)[:300] if err else None,
            }
        )

    # ------------------------------------------------------------ metrics

    def _replay(csv: Path, map_path: Path | None, explanations: str, prefix: str):
        out = files.safe_child(s.sessions_dir, files.new_name(prefix))
        assert out is not None
        s.sessions_dir.mkdir(parents=True, exist_ok=True)
        argv = runners.metrics_replay(s, csv, out, map_path)
        try:
            res = runners.run_checked(
                s, argv, cwd=s.repo_root, env=_metrics_env(explanations), timeout=REPLAY_TIMEOUT_S
            )
        except ProcessTimeout:
            raise
        except OSError as exc:
            return _err(f"metricsctl failed to start: {type(exc).__name__}", 500)
        if res.returncode != 0 or not (out / "meta.json").is_file():
            tail = (res.stderr or res.stdout or "").strip()[-800:]
            return _err(f"metricsctl replay exited {res.returncode}: {tail}", 500)
        (out / "webapp.json").write_text(json.dumps({"explanations": explanations}), encoding="utf-8")
        return jsonify({"ok": True, "session": out.name})

    def _explanations() -> str:
        return "configured" if request.form.get("explanations") == "configured" else "mock"

    @app.post("/api/metrics/demo")
    def metrics_demo():
        return _replay(s.demo_csv, None, _explanations(), "demo")

    @app.post("/api/metrics/upload")
    def metrics_upload():
        up = request.files.get("csv")
        if up is None or not up.filename:
            return _err("choose a CSV file")
        if not up.filename.lower().endswith(".csv"):
            return _err("only .csv files are accepted")
        data = up.stream.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            return _err("CSV is larger than 20 MB", 413)
        problem = files.csv_problem(data)
        if problem:
            return _err(problem)

        map_data = None
        mp = request.files.get("map")
        if mp is not None and mp.filename:
            if not mp.filename.lower().endswith(".json"):
                return _err("the replay map must be a .json file")
            map_data = mp.stream.read(MAX_MAP_BYTES + 1)
            if len(map_data) > MAX_MAP_BYTES:
                return _err("replay map is larger than 1 MB", 413)
            problem = files.map_problem(map_data)
            if problem:
                return _err(problem)

        s.uploads_dir.mkdir(parents=True, exist_ok=True)
        base = files.new_name("upload")
        csv_path = s.uploads_dir / f"{base}.csv"
        csv_path.write_bytes(data)
        map_path = None
        if map_data is not None:
            map_path = s.uploads_dir / f"{base}.map.json"
            map_path.write_bytes(map_data)
        return _replay(csv_path, map_path, _explanations(), "upload")

    @app.get("/api/sessions")
    def sessions():
        return jsonify({"ok": True, "sessions": files.list_sessions(s.sessions_dir)})

    @app.get("/api/sessions/<name>")
    def session_detail(name: str):
        folder = files.safe_child(s.sessions_dir, name)
        if folder is None or not (folder / "meta.json").is_file():
            abort(404)
        meta = files.read_json(folder / "meta.json") or {}
        anomalies = files.read_json(folder / "anomalies.json") or {}
        side = files.read_json(folder / "webapp.json") or {}
        rows = []
        for a in anomalies.get("anomalies") or []:
            if isinstance(a, dict):
                rows.append(
                    {
                        "id": a.get("id"),
                        "method": a.get("method"),
                        "metric": a.get("metric"),
                        "scope": a.get("scope"),
                        "pid": a.get("pid"),
                        "score": a.get("score"),
                        "evidence": a.get("evidence") if isinstance(a.get("evidence"), dict) else {},
                    }
                )
        return jsonify(
            {
                "ok": True,
                "name": folder.name,
                "meta": {k: meta.get(k) for k in ("source", "input_file", "platform", "rows", "process_name", "pid", "started_utc", "stopped_utc")},
                "anomalies": rows,
                "suppressed": anomalies.get("suppressed"),
                "explanations": side.get("explanations"),
                "has_report": (folder / "report.html").is_file(),
            }
        )

    @app.post("/api/sessions/<name>/analyze")
    def session_analyze(name: str):
        folder = files.safe_child(s.sessions_dir, name)
        if folder is None or not (folder / "samples.csv").is_file():
            abort(404)
        explanations = _explanations()
        argv = runners.metrics_analyze(s, folder)
        res = runners.run_checked(s, argv, cwd=s.repo_root, env=_metrics_env(explanations), timeout=ANALYZE_TIMEOUT_S)
        if res.returncode != 0:
            return _err(f"metricsctl analyze exited {res.returncode}: {(res.stderr or '')[-800:]}", 500)
        (folder / "webapp.json").write_text(json.dumps({"explanations": explanations}), encoding="utf-8")
        return jsonify({"ok": True, "session": folder.name})

    @app.get("/files/sessions/<name>/<filename>")
    def session_file(name: str, filename: str):
        path = files.safe_report_file(s.sessions_dir, name, filename, files.SESSION_FILES)
        if path is None:
            abort(404)
        mime = files.SESSION_FILES[filename]
        if mime != "text/html":
            mime = "application/json" if mime == "application/json" else "text/plain"
        resp = send_file(path, mimetype=mime + ("; charset=utf-8" if mime.startswith("text") else ""))
        if filename == "report.html":
            resp.headers["Content-Security-Policy"] = REPORT_CSP
        return resp

    # ------------------------------------------------------------ live capture

    @app.get("/api/live")
    def live_status():
        return jsonify(
            {"ok": True, "supported": live.supported(), "running": live.running, "target": live.target, "output": live.output()}
        )

    @app.post("/api/live/start")
    def live_start():
        if not live.supported():
            return _err("live capture is available on Windows only", 404)
        target = (request.form.get("target") or "").strip()
        ok, msg = live.start(target, _metrics_env(_explanations()))
        return jsonify({"ok": ok, "message": msg, "output": live.output()}), (200 if ok else 400)

    @app.post("/api/live/stop")
    def live_stop():
        if not live.supported():
            return _err("live capture is available on Windows only", 404)
        name, msg = live.stop()
        return jsonify({"ok": name is not None, "session": name, "message": msg, "output": live.output()})

    # ------------------------------------------------------------ secagent

    @app.get("/api/secagent/agents")
    def secagent_agents():
        argv = runners.secagent_agents(s)
        res = runners.run_checked(s, argv, cwd=s.repo_root, timeout=AGENTS_TIMEOUT_S)
        if res.returncode != 0:
            return _err("secagent agents failed; is secagent installed in this Python?", 500)
        agents = []
        for line in res.stdout.splitlines():
            name, _, desc = line.partition(":")
            if desc:
                agents.append({"name": name.strip(), "description": desc.strip()})
        return jsonify({"ok": True, "agents": agents})

    @app.post("/api/secagent/run")
    def secagent_run():
        sample = request.form.get("sample", "")
        mode = request.form.get("mode", "auto")
        router = request.form.get("router", "")
        if sample not in s.samples:
            return _err("unknown sample project")
        if mode not in runners.SECAGENT_MODES:
            return _err("mode must be auto or prompt")
        if router != "llm" and router not in s.mock_scripts:
            return _err("unknown router")
        if jobs.any_running():
            return _err("a secagent run is already in progress", 409)
        run_id = files.new_name("web")
        run_dir = files.safe_child(s.runs_dir, run_id)
        assert run_dir is not None
        run_dir.mkdir(parents=True, exist_ok=False)
        (run_dir / "webapp.json").write_text(
            json.dumps({"sample": sample, "mode": mode, "router": router}), encoding="utf-8"
        )
        mock_key = None if router == "llm" else router
        argv = runners.secagent_run(s, sample, mode, run_dir, mock_key)
        proc = runners.popen_checked(s, argv, cwd=s.repo_root, env=_secagent_env(router))
        jobs.add(SecagentJob(run_id, proc))
        return jsonify({"ok": True, "run_id": run_id})

    @app.get("/api/secagent/runs")
    def secagent_runs():
        return jsonify({"ok": True, "runs": files.list_runs(s.runs_dir)})

    def _diff(run_dir: Path, upgrade: Any) -> str | None:
        if not isinstance(upgrade, dict):
            return None
        parent, commit = upgrade.get("parent_sha"), upgrade.get("commit")
        if not (isinstance(parent, str) and isinstance(commit, str)):
            return None
        workdir = run_dir / "workdir"
        if not workdir.is_dir():
            return None
        try:
            argv = runners.git_diff(s, workdir, parent, commit)
        except runners.CommandNotAllowed:
            return None
        try:
            res = runners.run_checked(s, argv, cwd=workdir, env=runners.git_env(), timeout=GIT_TIMEOUT_S)
        except ProcessTimeout as exc:
            return f"(diff unavailable: {exc})"
        if res.returncode != 0:
            return "(diff unavailable: the commit is no longer in the workdir)"
        return res.stdout

    @app.get("/api/secagent/runs/<run_id>")
    def secagent_run_status(run_id: str):
        run_dir = files.safe_child(s.runs_dir, run_id)
        if run_dir is None or not run_dir.is_dir():
            abort(404)
        job = jobs.get(run_id)
        state = files.read_json(run_dir / "state.json")
        side = files.read_json(run_dir / "webapp.json") or {}
        if not isinstance(state, dict):
            state = {}
        history = state.get("history") or []
        timeline = [
            {"agent": h.get("agent"), "reason": h.get("reason"), "ts": h.get("ts")}
            for h in history
            if isinstance(h, dict)
        ]
        verify = state.get("verify") if isinstance(state.get("verify"), dict) else {}
        plan = state.get("plan") if isinstance(state.get("plan"), dict) else {}
        report = run_dir / "report.md"
        running = bool(job and job.running)
        return jsonify(
            {
                "ok": True,
                "run_id": run_id,
                "sample": side.get("sample"),
                "mode": side.get("mode") or state.get("mode"),
                "router": side.get("router"),
                "running": running,
                "returncode": job.returncode if job else None,
                "awaiting_approval": bool(job and job.awaiting_approval and running),
                "decision": job.decision if job else None,
                "plan": [
                    {k: a.get(k) for k in ("manifest", "package", "from", "to", "breaking_risk", "note")}
                    for a in (plan.get("actions") or [])
                    if isinstance(a, dict)
                ],
                "timeline": timeline,
                "rolled_back": bool(verify.get("rolled_back")),
                "tests_passed": verify.get("tests_passed"),
                "verdicts": [r for r in verify.get("verdicts") or [] if isinstance(r, dict)],
                "unscanned_versions": verify.get("unscanned_versions") or [],
                "ai_review": [r for r in state.get("ai_review") or [] if isinstance(r, dict)],
                "degraded": bool(state.get("degraded")),
                "timed_out": bool(job and job.timed_out),
                "last_error": state.get("last_error"),
                "branch": (state.get("upgrade") or {}).get("branch") if isinstance(state.get("upgrade"), dict) else None,
                "diff": None if running else _diff(run_dir, state.get("upgrade")),
                "report_html": markdown.render(report.read_text(encoding="utf-8"))
                if (report.is_file() and not running)
                else None,
                "output": list(job.reader.lines)[-30:] if job else [],
            }
        )

    @app.post("/api/secagent/runs/<run_id>/approve")
    def secagent_approve(run_id: str):
        if files.safe_child(s.runs_dir, run_id) is None:
            abort(404)
        job = jobs.get(run_id)
        if job is None:
            abort(404)
        decision = request.form.get("decision")
        if decision not in ("approve", "reject"):
            return _err("decision must be approve or reject")
        if not job.answer(decision == "approve"):
            return _err("this run is not waiting for approval", 409)
        return jsonify({"ok": True, "decision": job.decision})

    @app.get("/files/runs/<run_id>/<filename>")
    def run_file(run_id: str, filename: str):
        path = files.safe_report_file(s.runs_dir, run_id, filename, files.RUN_FILES)
        if path is None:
            abort(404)
        mime = "application/json" if filename.endswith(".json") else "text/plain; charset=utf-8"
        return send_file(path, mimetype=mime)

    return app
