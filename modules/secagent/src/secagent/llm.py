"""Python LLM client: config/llm.json + env overrides, mock + OpenAI-compat."""

from __future__ import annotations

import contextvars
import json
import os
import re
import time
from pathlib import Path
from typing import Any

import httpx

from secagent.paths import find_repo_root, llm_config_path, prompts_dir

SECRET_RE = re.compile(
    r"(?i)(api[_-]?key|authorization|bearer)\s*[:=]\s*([^\s,;\"']+)"
)


_CURRENT_LLM: contextvars.ContextVar = contextvars.ContextVar(
    "secagent_current_llm", default=None
)


def set_current_llm(client: Any):
    return _CURRENT_LLM.set(client)


def reset_current_llm(token: contextvars.Token) -> None:
    _CURRENT_LLM.reset(token)


def get_current_llm() -> Any:
    return _CURRENT_LLM.get()


def redact(text: str) -> str:
    return SECRET_RE.sub(r"\1: [REDACTED]", text)


def strip_model_text(text: str) -> str:
    """Drop a BOM, outer whitespace, and one surrounding Markdown code fence.

    Some models wrap JSON in ```json ... ``` even when told to reply with JSON
    only. Same rules as strip_model_text in shared/src/json_util.c.
    """
    text = text.removeprefix("\ufeff").strip()
    if text.startswith("```"):
        _, _, body = text.partition("\n")
        text = body.strip().removesuffix("```").strip()
    return text


def load_llm_config(repo_root: Path | None = None) -> dict[str, Any]:
    root = repo_root or find_repo_root()
    cfg: dict[str, Any] = {
        "provider": "openai_compat",
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "qwen2.5:7b-instruct",
        "api_key": "",
        "fixture_dir": "tests/fixtures/llm",
        "log_path": "sessions/llm.jsonl",
    }
    path = llm_config_path(root)
    if path.is_file():
        cfg.update(json.loads(path.read_text(encoding="utf-8")))

    provider = os.environ.get("SECAGENT_LLM") or os.environ.get("LLM_PROVIDER")
    if provider:
        cfg["provider"] = provider
    if os.environ.get("LLM_BASE_URL"):
        cfg["base_url"] = os.environ["LLM_BASE_URL"]
    if os.environ.get("LLM_MODEL"):
        cfg["model"] = os.environ["LLM_MODEL"]
    if os.environ.get("LLM_API_KEY"):
        cfg["api_key"] = os.environ["LLM_API_KEY"]
    if os.environ.get("SECAGENT_MOCK_SCRIPT"):
        cfg["mock_script"] = os.environ["SECAGENT_MOCK_SCRIPT"]
    cfg["_repo_root"] = str(root)
    return cfg


def load_prompt(name: str, repo_root: Path | None = None) -> str:
    path = prompts_dir(repo_root) / f"{name}.txt"
    return path.read_text(encoding="utf-8")


def _prompt_key(system: str) -> str:
    first = system.strip().splitlines()[0].strip() if system.strip() else "unknown"
    return first


class LlmClient:
    def __init__(self, config: dict[str, Any] | None = None, repo_root: Path | None = None) -> None:
        self.repo_root = repo_root or find_repo_root()
        self.config = config or load_llm_config(self.repo_root)
        self._mock_index = 0
        self._mock_lines: list[str] | None = None
        # Scripted replies for prompts other than the router, keyed by prompt name.
        self._mock_replies: dict[str, str] = {}
        script = self.config.get("mock_script")
        if script:
            self._load_script(Path(script))

    def _load_script(self, path: Path) -> None:
        text = path.read_text(encoding="utf-8")
        lines = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                data = None  # kept as is, to script a malformed router reply
            if isinstance(data, dict) and "prompt" in data and "reply" in data:
                self._mock_replies[str(data["prompt"])] = json.dumps(data["reply"])
                continue
            lines.append(line)
        self._mock_lines = lines
        self._mock_index = 0

    def can_answer(self, prompt: str) -> bool:
        """False when a router script is loaded and has no reply for this prompt."""
        return self._mock_lines is None or prompt in self._mock_replies

    def set_mock_script(self, path: Path) -> None:
        self.config["provider"] = "mock"
        self._load_script(path)

    def _log(self, record: dict[str, Any]) -> None:
        log_path = Path(self.config.get("log_path") or "sessions/llm.jsonl")
        if not log_path.is_absolute():
            log_path = self.repo_root / log_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        safe = json.loads(redact(json.dumps(record)))
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(safe) + "\n")

    def complete_json(
        self,
        system: str,
        user: str,
        schema_hint: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Return (parsed_json, error). Retries once on invalid JSON."""
        err: str | None = None
        last_raw = ""
        for attempt in range(2):
            attempt_user = user
            if attempt == 1 and err:
                attempt_user = user + "\n\nPrevious response failed validation: " + err
            raw, call_err = self._complete_once(system, attempt_user)
            last_raw = raw or ""
            if call_err:
                err = call_err
                continue
            try:
                data = json.loads(strip_model_text(last_raw))
            except json.JSONDecodeError as exc:
                err = f"invalid JSON: {exc}; reply began {last_raw[:80]!r}"
                continue
            if not isinstance(data, dict):
                err = "response is not a JSON object"
                continue
            if schema_hint:
                missing = [k for k in schema_hint if k not in data]
                if missing:
                    err = f"missing keys: {missing}"
                    continue
            self._log(
                {
                    "provider": self.config.get("provider"),
                    "model": self.config.get("model"),
                    "prompt": _prompt_key(system),
                    "attempt": attempt,
                    "ok": True,
                    "bytes_in": len(system) + len(attempt_user),
                    "bytes_out": len(last_raw),
                    "reason": data.get("reason"),
                }
            )
            return data, None
        self._log(
            {
                "provider": self.config.get("provider"),
                "model": self.config.get("model"),
                "prompt": _prompt_key(system),
                "ok": False,
                "error": err,
                "bytes_out": len(last_raw),
            }
        )
        return None, err

    def _complete_once(self, system: str, user: str) -> tuple[str | None, str | None]:
        provider = (self.config.get("provider") or "mock").lower()
        if provider in ("mock", "secagent_mock"):
            return self._mock_complete(system)
        return self._http_complete(system, user)

    def _mock_complete(self, system: str) -> tuple[str | None, str | None]:
        if _prompt_key(system) in self._mock_replies:
            return self._mock_replies[_prompt_key(system)], None
        if self._mock_lines is not None:
            if self._mock_index >= len(self._mock_lines):
                # Default finish when script exhausted
                return json.dumps(
                    {"action": "finish", "agent": "", "reason": "script exhausted", "input": {}}
                ), None
            line = self._mock_lines[self._mock_index]
            self._mock_index += 1
            return line, None

        # Fixture dir keyed by prompt name (same idea as C mock)
        key = _prompt_key(system)
        fixture_dir = Path(self.config.get("fixture_dir") or "tests/fixtures/llm")
        if not fixture_dir.is_absolute():
            # Prefer secagent fixtures, then repo fixtures
            candidates = [
                self.repo_root / "modules" / "secagent" / "tests" / "fixtures" / f"{key}.jsonl",
                self.repo_root / fixture_dir / f"{key}.json",
                self.repo_root / fixture_dir / f"{key}.jsonl",
            ]
        else:
            candidates = [fixture_dir / f"{key}.json", fixture_dir / f"{key}.jsonl"]
        for path in candidates:
            if path.is_file():
                if path.suffix == ".jsonl":
                    lines = [
                        ln.strip()
                        for ln in path.read_text(encoding="utf-8").splitlines()
                        if ln.strip() and not ln.strip().startswith("#")
                    ]
                    self._mock_lines = lines
                    self._mock_index = 0
                    return self._mock_complete(system)
                return path.read_text(encoding="utf-8"), None
        return None, f"mock fixture not found for prompt {key!r}"

    def _http_complete(self, system: str, user: str) -> tuple[str | None, str | None]:
        base = (self.config.get("base_url") or "").rstrip("/")
        url = f"{base}/chat/completions"
        headers = {"Content-Type": "application/json"}
        api_key = self.config.get("api_key") or ""
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        payload = {
            "model": self.config.get("model"),
            "temperature": 0,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        started = time.perf_counter()
        try:
            with httpx.Client(timeout=60.0) as client:
                resp = client.post(url, headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:  # noqa: BLE001 — surface as LLM error
            return None, f"http error: {exc}"
        latency_ms = int((time.perf_counter() - started) * 1000)
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            return None, "unexpected chat completions shape"
        if len(content) > 32 * 1024:
            content = content[: 32 * 1024]
        self._log(
            {
                "provider": self.config.get("provider"),
                "model": self.config.get("model"),
                "latency_ms": latency_ms,
                "prompt": _prompt_key(system),
                "bytes_out": len(content),
            }
        )
        return content, None
