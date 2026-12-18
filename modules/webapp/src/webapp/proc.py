"""Child processes that can be killed together with everything they started.

Windows: each child gets a new process group and is placed in a Job Object.
Terminating the job ends the child and all its descendants. The job is
marked kill-on-close, so if the web app exits its children go too.

POSIX: each child starts a new session (its own process group), and the
whole group gets SIGKILL.

The child is assigned to the job right after it starts. A grandchild
spawned in that first instant would escape; the programs we run (metricsctl,
python -m secagent) do not start children that early.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys

WINDOWS = sys.platform == "win32"


class ProcessTimeout(Exception):
    def __init__(self, label: str, seconds: float) -> None:
        self.label = label
        self.seconds = seconds
        super().__init__(
            f"{label} timed out after {seconds:g} s; it and its child processes were stopped"
        )


if WINDOWS:
    import ctypes
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateJobObjectW.restype = wintypes.HANDLE
    _k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _k32.SetInformationJobObject.restype = wintypes.BOOL
    _k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    _k32.AssignProcessToJobObject.restype = wintypes.BOOL
    _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _k32.TerminateJobObject.restype = wintypes.BOOL
    _k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]

    class _BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [(n, ctypes.c_uint64) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
        )]

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimits),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _JobObjectExtendedLimitInformation = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

    def _new_job(proc: subprocess.Popen) -> int | None:
        job = _k32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = _ExtendedLimits()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        _k32.SetInformationJobObject(job, _JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info))
        if not _k32.AssignProcessToJobObject(job, int(proc._handle)):  # noqa: SLF001
            _k32.CloseHandle(job)
            return None
        return job


class TreeProcess(subprocess.Popen):
    """A Popen whose whole process tree can be killed with kill_tree()."""

    def __init__(self, argv: list[str], **kwargs) -> None:
        if kwargs.get("shell"):
            raise ValueError("running through a shell is not allowed")
        kwargs["shell"] = False
        if WINDOWS:
            kwargs["creationflags"] = kwargs.get("creationflags", 0) | subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        super().__init__(argv, **kwargs)
        self._job = _new_job(self) if WINDOWS else None

    def kill_tree(self) -> None:
        if WINDOWS:
            if self._job:
                _k32.TerminateJobObject(self._job, 1)
            if self.poll() is None:
                self.kill()
        else:
            try:
                os.killpg(self.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                if self.poll() is None:
                    self.kill()

    def release(self) -> None:
        """Drop the job handle (Windows). Kill-on-close ends any leftovers."""
        if WINDOWS and self._job:
            _k32.CloseHandle(self._job)
            self._job = None
        elif not WINDOWS:
            try:
                os.killpg(self.pid, signal.SIGKILL)  # leftovers of a finished child
            except (ProcessLookupError, PermissionError):
                pass


def label_for(argv: list[str]) -> str:
    exe = os.path.basename(argv[0]).lower()
    if exe.startswith("python") and argv[1:3] == ["-m", "secagent"]:
        return "secagent " + (argv[3] if len(argv) > 3 else "")
    if exe.startswith("metricsctl"):
        return "metricsctl " + (argv[1] if len(argv) > 1 else "live capture")
    if exe.startswith("git"):
        return "git diff"
    return exe


def run_tree(
    argv: list[str], *, cwd: str, env: dict[str, str], timeout: float
) -> subprocess.CompletedProcess[str]:
    """Like subprocess.run(capture_output=True), but a timeout kills the whole tree."""
    proc = TreeProcess(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill_tree()
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            raise ProcessTimeout(label_for(argv), timeout) from None
    finally:
        proc.release()
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)
