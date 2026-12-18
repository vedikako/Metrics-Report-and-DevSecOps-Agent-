"""Safe lookups inside sessions/ and runs/. Browser text never becomes a path directly."""

from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")

SESSION_FILES = {
    "report.html": "text/html",
    "report.md": "text/markdown",
    "anomalies.json": "application/json",
    "summary.json": "application/json",
    "meta.json": "application/json",
    "samples.csv": "text/csv",
}
RUN_FILES = {
    "report.md": "text/markdown",
    "state.json": "application/json",
}


_NUMBER = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$")


def csv_problem(data: bytes) -> str | None:
    """Return why data is not an acceptable CSV upload, or None if it is."""
    if not data:
        return "the CSV is empty"
    if b"\x00" in data:
        return "the CSV contains NUL bytes"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        return f"the CSV is not valid UTF-8 (byte {exc.start})"
    text = text.removeprefix("﻿")
    header = text.split("\n", 1)[0].rstrip("\r")
    fields = [f.strip().strip('"') for f in header.split(",")]
    if len(fields) < 2 or any(not f for f in fields):
        return "the first line is not a header row of comma-separated column names"
    if all(_NUMBER.match(f) for f in fields):
        return "the first line looks like data, not a header row"
    return None


def map_problem(data: bytes) -> str | None:
    """Return why data is not an acceptable replay map, or None if it is."""
    try:
        obj = json.loads(data.decode("utf-8"))
    except UnicodeDecodeError:
        return "the replay map is not valid UTF-8"
    except ValueError:
        return "the replay map is not valid JSON"
    if not isinstance(obj, dict):
        return "the replay map must be a JSON object"
    return None


def new_name(prefix: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{prefix}-{stamp}-{secrets.token_hex(3)}"


def safe_child(base: Path, name: str) -> Path | None:
    """Return base/name only if name is a plain directory-entry name inside base."""
    if not isinstance(name, str) or not NAME_RE.match(name) or ".." in name:
        return None
    base = base.resolve()
    target = (base / name).resolve()
    if target.parent != base:
        return None
    return target


def safe_report_file(base: Path, name: str, filename: str, allowed: dict[str, str]) -> Path | None:
    if filename not in allowed:
        return None
    folder = safe_child(base, name)
    if folder is None or not folder.is_dir():
        return None
    target = (folder / filename).resolve()
    if target.parent != folder or not target.is_file():
        return None
    return target


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def list_sessions(sessions_dir: Path) -> list[dict[str, Any]]:
    if not sessions_dir.is_dir():
        return []
    out = []
    for d in sessions_dir.iterdir():
        if not d.is_dir() or not NAME_RE.match(d.name):
            continue
        if not (d / "meta.json").is_file():
            continue
        meta = read_json(d / "meta.json") or {}
        out.append(
            {
                "name": d.name,
                "source": meta.get("source"),
                "input_file": meta.get("input_file"),
                "rows": meta.get("rows"),
                "anomalies": meta.get("anomalies_reported"),
                "has_report": (d / "report.html").is_file(),
                "mtime": d.stat().st_mtime,
            }
        )
    out.sort(key=lambda r: r["mtime"], reverse=True)
    return out


def list_runs(runs_dir: Path) -> list[dict[str, Any]]:
    if not runs_dir.is_dir():
        return []
    out = []
    for d in runs_dir.iterdir():
        if not d.is_dir() or not NAME_RE.match(d.name) or not (d / "state.json").is_file():
            continue
        side = read_json(d / "webapp.json") or {}
        out.append(
            {
                "id": d.name,
                "sample": side.get("sample"),
                "mode": side.get("mode"),
                "router": side.get("router"),
                "mtime": d.stat().st_mtime,
            }
        )
    out.sort(key=lambda r: r["mtime"], reverse=True)
    return out
