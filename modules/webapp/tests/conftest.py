from __future__ import annotations

import time
from pathlib import Path

import os

import pytest
from flask.testing import FlaskClient

from webapp import create_app
from webapp.settings import default_settings

H = {"X-Webapp": "1"}
PORT = 5000
BASE = f"http://127.0.0.1:{PORT}"


class LoopbackClient(FlaskClient):
    """Sends Host: 127.0.0.1:5000 like a browser on the real server would."""

    def open(self, *args, **kwargs):
        kwargs.setdefault("base_url", BASE)
        return super().open(*args, **kwargs)


@pytest.fixture
def settings(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SECAGENT_LLM", "mock")
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    return default_settings(sessions_dir=tmp_path / "sessions", runs_dir=tmp_path / "runs", port=PORT)


@pytest.fixture
def app(settings):
    a = create_app(settings)
    a.config["TESTING"] = True
    a.test_client_class = LoopbackClient
    return a


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def needs_metricsctl(settings):
    if settings.metricsctl is None:
        if os.environ.get("WEBAPP_REQUIRE_METRICSCTL") == "1":
            pytest.fail("WEBAPP_REQUIRE_METRICSCTL=1 but metricsctl was not found; check METRICSCTL")
        pytest.skip("metricsctl not built; set METRICSCTL")


def wait_run(client, run_id: str, timeout: float = 120.0, on_poll=None) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        st = client.get(f"/api/secagent/runs/{run_id}").get_json()
        if on_poll:
            on_poll(st)
        if not st["running"]:
            return st
        time.sleep(0.25)
    raise AssertionError(f"run {run_id} did not finish in {timeout}s")
