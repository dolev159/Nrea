"""Shared process measurement for Wave 1D benchmark runners.

On this Linux kernel, wait4/rusage.ru_maxrss from a large Python parent can
report max(child peak, parent high-water mark). Peak RSS is therefore taken
from a tiny C helper that wait4s the target from a low-RSS process. If the
helper cannot be built, VmHWM is sampled from /proc/<pid>/status.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HELPER_SRC = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *rss_path;
    pid_t pid;
    int status = 0;
    struct rusage usage;
    FILE *out;

    if (argc < 2) {
        return 2;
    }
    rss_path = getenv("NREA_RSS_FILE");
    pid = fork();
    if (pid < 0) {
        return 1;
    }
    if (pid == 0) {
        execvp(argv[1], &argv[1]);
        perror("execvp");
        _exit(127);
    }
    if (wait4(pid, &status, 0, &usage) < 0) {
        return 1;
    }
    if (rss_path && rss_path[0]) {
        out = fopen(rss_path, "w");
        if (out) {
            fprintf(out, "%ld\n", usage.ru_maxrss);
            fclose(out);
        }
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 1;
}
"""

_HELPER_PATH: Path | None = None
_HELPER_FAILED = False


def _child_hwm_kb(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    except OSError:
        return 0
    return 0


def _helper_binary() -> Path | None:
    global _HELPER_PATH, _HELPER_FAILED
    if _HELPER_PATH is not None:
        return _HELPER_PATH
    if _HELPER_FAILED:
        return None
    gcc = shutil.which("gcc")
    if not gcc:
        _HELPER_FAILED = True
        return None
    dest = Path("/tmp/nrea-rss-measure")
    src = Path("/tmp/nrea-rss-measure.c")
    src.write_text(HELPER_SRC, encoding="utf-8")
    compiled = subprocess.run(
        [gcc, "-O2", "-o", str(dest), str(src)],
        capture_output=True,
        text=True,
        check=False,
    )
    if compiled.returncode != 0 or not dest.is_file():
        _HELPER_FAILED = True
        return None
    dest.chmod(0o755)
    _HELPER_PATH = dest
    return dest


def _run_with_proc_hwm(
    cmd: list[str],
    cwd: Path | str | None,
    timeout: float | None,
    stdin_devnull: bool,
) -> dict:
    start = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdin=subprocess.DEVNULL if stdin_devnull else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    peak = 0
    timed_out = False
    deadline = None if timeout is None else time.time() + timeout
    while True:
        peak = max(peak, _child_hwm_kb(proc.pid))
        if proc.poll() is not None:
            break
        if deadline is not None and time.time() > deadline:
            proc.kill()
            timed_out = True
            proc.wait()
            break
    stdout, stderr = proc.communicate()
    elapsed = time.perf_counter() - start
    if timed_out:
        return {
            "cmd": cmd,
            "exit": None,
            "seconds": elapsed,
            "peak_rss_kb": peak,
            "stdout": stdout,
            "stderr": stderr,
            "status": "INFRASTRUCTURE_FAILURE",
            "reason": "timeout",
            "rss_method": "proc-vmhwm",
        }
    return {
        "cmd": cmd,
        "exit": proc.returncode,
        "seconds": elapsed,
        "peak_rss_kb": peak,
        "stdout": stdout,
        "stderr": stderr,
        "status": "EVALUATED",
        "reason": None,
        "rss_method": "proc-vmhwm",
    }


def run_measured(
    cmd: list[str],
    cwd: Path | str | None = None,
    timeout: float | None = None,
    stdin_devnull: bool = False,
) -> dict:
    helper = _helper_binary()
    if helper is None:
        return _run_with_proc_hwm(cmd, cwd, timeout, stdin_devnull)

    rss_fd, rss_name = tempfile.mkstemp(prefix="nrea-rss-", suffix=".txt")
    os.close(rss_fd)
    env = os.environ.copy()
    env["NREA_RSS_FILE"] = rss_name
    start = time.perf_counter()
    proc = subprocess.Popen(
        [str(helper), *cmd],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL if stdin_devnull else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        stdout, stderr = proc.communicate()
    elapsed = time.perf_counter() - start
    peak = 0
    try:
        peak = int(Path(rss_name).read_text(encoding="utf-8").strip() or "0")
    except (OSError, ValueError):
        peak = 0
    try:
        os.unlink(rss_name)
    except OSError:
        pass
    if timed_out:
        return {
            "cmd": cmd,
            "exit": None,
            "seconds": elapsed,
            "peak_rss_kb": peak,
            "stdout": stdout or "",
            "stderr": stderr or "",
            "status": "INFRASTRUCTURE_FAILURE",
            "reason": "timeout",
            "rss_method": "helper-wait4-ru_maxrss",
        }
    return {
        "cmd": cmd,
        "exit": proc.returncode,
        "seconds": elapsed,
        "peak_rss_kb": peak,
        "stdout": stdout or "",
        "stderr": stderr or "",
        "status": "EVALUATED",
        "reason": None,
        "rss_method": "helper-wait4-ru_maxrss",
    }
