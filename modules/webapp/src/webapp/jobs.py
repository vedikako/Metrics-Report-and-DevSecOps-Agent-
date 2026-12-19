"""Background processes: secagent runs and the interactive live capture."""

from __future__ import annotations

import re
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path

from webapp import runners
from webapp.proc import ProcessTimeout, TreeProcess
from webapp.settings import Settings

APPROVAL_MARKER = "Apply these edits on a sandbox branch? [y/n]"
# A secagent run (including time spent waiting for Approve/Reject) is stopped
# with its whole process tree after this long.
SECAGENT_TIMEOUT_S = 15 * 60
LIVE_STOP_TIMEOUT_S = 60
_WROTE_RE = re.compile(r"^wrote (\S.*)$")
# metricsctl prints its prompt without a newline, so it lands at the start of
# the next line it writes: "metrics> capturing ...".
_PROMPT_RE = re.compile(r"^(?:metrics> ?)+")


class _ProcReader:
    """Collect a child's merged stdout/stderr on a thread."""

    def __init__(self, proc: subprocess.Popen[str], on_line=None) -> None:
        self.proc = proc
        self.lines: deque[str] = deque(maxlen=400)
        self._on_line = on_line
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def _pump(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.rstrip("\r\n")
            self.lines.append(line)
            if self._on_line:
                self._on_line(line)

    def join(self, timeout: float | None = None) -> None:
        self._thread.join(timeout)

    def send(self, text: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(text)
        self.proc.stdin.flush()


class SecagentJob:
    def __init__(self, run_id: str, proc: TreeProcess, timeout: float = SECAGENT_TIMEOUT_S) -> None:
        self.run_id = run_id
        self.proc = proc
        self.timeout = timeout
        self.awaiting_approval = False
        self.decision: str | None = None
        self.timed_out = False
        self._lock = threading.Lock()
        self.reader = _ProcReader(proc, self._on_line)
        self._watchdog = threading.Thread(target=self._watch, daemon=True)
        self._watchdog.start()

    def _watch(self) -> None:
        try:
            self.proc.wait(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            self.timed_out = True
            self.proc.kill_tree()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            self.reader.lines.append(str(ProcessTimeout("secagent run", self.timeout)))
        finally:
            self.proc.release()

    def _on_line(self, line: str) -> None:
        if APPROVAL_MARKER in line:
            with self._lock:
                self.awaiting_approval = True

    @property
    def running(self) -> bool:
        return self.proc.poll() is None

    @property
    def returncode(self) -> int | None:
        return self.proc.poll()

    def answer(self, approve: bool) -> bool:
        with self._lock:
            if not self.awaiting_approval or not self.running:
                return False
            self.awaiting_approval = False
            self.decision = "approved" if approve else "rejected"
        try:
            self.reader.send("y\n" if approve else "n\n")
        except (OSError, ValueError):
            return False
        return True

    def wait(self, timeout: float) -> int | None:
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None
        self.reader.join(5)
        return self.proc.returncode


class JobTable:
    def __init__(self) -> None:
        self._jobs: dict[str, SecagentJob] = {}
        self._lock = threading.Lock()

    def add(self, job: SecagentJob) -> None:
        with self._lock:
            self._jobs[job.run_id] = job

    def get(self, run_id: str) -> SecagentJob | None:
        with self._lock:
            return self._jobs.get(run_id)

    def any_running(self) -> bool:
        with self._lock:
            return any(j.running for j in self._jobs.values())


class LiveCapture:
    """Drives the interactive metricsctl process through stdin (Windows only).

    One capture at a time: the lock is held for the whole start (including the
    wait for metricsctl to confirm) and the whole stop, and start refuses while
    a capture process is alive.
    """

    def __init__(self, settings: Settings) -> None:
        self.s = settings
        self.proc: TreeProcess | None = None
        self.reader: _ProcReader | None = None
        self.target: str | None = None
        self._lock = threading.Lock()

    @staticmethod
    def supported() -> bool:
        return sys.platform == "win32"

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def output(self) -> list[str]:
        lines = list(self.reader.lines)[-40:] if self.reader else []
        return [_PROMPT_RE.sub("", line) for line in lines]

    def start(self, target: str, env: dict[str, str]) -> tuple[bool, str]:
        if not self.supported():
            return False, "live capture is available on Windows only"
        if target and not runners.LIVE_TARGET_RE.match(target):
            return False, "process must be a PID or a plain process name"
        if not self._lock.acquire(blocking=False):
            return False, "a capture is already starting or stopping"
        try:
            if self.running:
                return False, "a capture is already running"
            argv = runners.metrics_live(self.s)
            self.proc = runners.popen_checked(self.s, argv, cwd=self.s.repo_root, env=env)
            self.reader = _ProcReader(self.proc)
            self.target = target or None
            self.reader.send(f"start {target}\n" if target else "start\n")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if any(l.startswith("capturing ") for l in self.output()):
                    return True, "capturing"
                if not self.running:
                    break
                time.sleep(0.1)
            # Start did not confirm: report what metricsctl said, then end it.
            msg = "; ".join(l for l in self.output() if l and not l.startswith("metricsctl:")) or "start failed"
            self._quit(timeout=10)
            return False, msg
        finally:
            self._lock.release()

    def _quit(self, timeout: float) -> tuple[list[str], bool]:
        """Ask metricsctl to stop and exit. Returns (output, timed_out)."""
        proc, timed_out = self.proc, False
        if proc is None:
            return [], False
        try:
            if proc.poll() is None:
                self.reader.send("stop\n")
                self.reader.send("quit\n")
        except (OSError, ValueError):
            pass
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill_tree()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        finally:
            proc.release()
            self.proc = None
        self.reader.join(5)
        if timed_out:
            self.reader.lines.append(str(ProcessTimeout("metricsctl live capture stop", timeout)))
        return self.output(), timed_out

    def stop(self) -> tuple[str | None, str]:
        """Return (session name, message)."""
        with self._lock:
            if not self.running:
                return None, "no capture is running"
            lines, timed_out = self._quit(timeout=LIVE_STOP_TIMEOUT_S)
        if timed_out:
            return None, str(ProcessTimeout("metricsctl live capture stop", LIVE_STOP_TIMEOUT_S))
        for line in reversed(lines):
            m = _WROTE_RE.match(line.strip())
            if m:
                path = (self.s.repo_root / m.group(1).strip()).resolve()
                if path.parent == self.s.sessions_dir.resolve() and path.is_dir():
                    return path.name, "stopped"
                return None, "capture wrote outside the sessions folder"
        return None, "capture stopped without writing a session"
