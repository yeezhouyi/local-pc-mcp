"""L2 controlled Windows/WSL command execution and background task management."""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from security import BASE_DIR, SecurityManager


@dataclass
class BackgroundTask:
    task_id: str
    argv: list[str]
    cwd: Path
    log_path: Path
    started_at: str
    process: subprocess.Popen[str]


class BackgroundTaskManager:
    """Manages long-running background subprocesses launched by MCP."""

    def __init__(self, logs_dir: Path | None = None) -> None:
        self.logs_dir = logs_dir or (BASE_DIR / "logs" / "tasks")
        self.tasks: dict[str, BackgroundTask] = {}
        self._lock = threading.Lock()

    def start(self, argv: list[str], cwd: Path) -> BackgroundTask:
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        task_id = f"task_{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
        log_path = self.logs_dir / f"{task_id}.log"

        env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        log_fh = log_path.open("w", encoding="utf-8", errors="replace")
        try:
            proc = subprocess.Popen(
                argv,
                cwd=str(cwd),
                shell=False,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
            )
        except Exception:
            log_fh.close()
            raise
        # Close parent's handle copy after child inherits stdout/stderr
        log_fh.close()

        task = BackgroundTask(
            task_id=task_id,
            argv=argv,
            cwd=cwd,
            log_path=log_path,
            started_at=time.strftime("%Y-%m-%d %H:%M:%S"),
            process=proc,
        )
        with self._lock:
            self.tasks[task_id] = task
        return task

    def _status_str(self, task: BackgroundTask) -> str:
        rc = task.process.poll()
        return "running" if rc is None else f"exited({rc})"

    def _tail_log(self, log_path: Path, tail_lines: int) -> str:
        if not log_path.exists():
            return "[log file not created yet]"
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        limit = max(1, min(tail_lines, 300))
        return "\n".join(lines[-limit:]) if lines else "[empty log]"

    def kill(self, task_id: str) -> str:
        with self._lock:
            task = self.tasks.get(task_id)
        if task is None:
            raise KeyError(f"Unknown task_id: {task_id}")
        if task.process.poll() is not None:
            return f"Task {task_id} already exited with code {task.process.returncode}."

        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(task.process.pid)],
                shell=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
        else:
            task.process.terminate()
            try:
                task.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                task.process.kill()
        try:
            task.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
        return f"Killed task {task_id} (PID {task.process.pid})."


def register_exec_tools(
    mcp: MCPServer,
    sec: SecurityManager,
    task_manager: BackgroundTaskManager | None = None,
) -> BackgroundTaskManager:
    """Register L2 command execution, WSL execution, and background task tools."""
    mgr = task_manager or BackgroundTaskManager()

    @mcp.tool()
    def run_command(argv: list[str], cwd: str = ".", timeout_sec: int = 15) -> str:
        """L2 exec: Run an allowlisted Windows command without shell expansion.

        Keep synchronous commands fast (<15s) to avoid Gemini's 20s hard timeout;
        use manage_background_task for longer runs.
        """
        t0 = time.monotonic()
        args = {"argv": argv, "cwd": cwd, "timeout_sec": timeout_sec}
        try:
            sec.check_kill_switch()
            cleaned_argv = sec.validate_command(argv, is_wsl=False)
            safe_cwd = sec.resolve_safe_path(cwd)
            if not safe_cwd.is_dir():
                raise NotADirectoryError(f"cwd is not a directory: {safe_cwd}")

            bounded_timeout = max(1, min(timeout_sec, sec.max_timeout_sec))
            env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
            proc = subprocess.run(
                cleaned_argv,
                cwd=str(safe_cwd),
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=bounded_timeout,
                env=env,
            )
            sec.audit(
                "run_command",
                args,
                f"rc:{proc.returncode}",
                int((time.monotonic() - t0) * 1000),
            )
            return (
                f"Exit Code: {proc.returncode}\n"
                f"--- STDOUT ---\n{sec.truncate_output(proc.stdout)}\n"
                f"--- STDERR ---\n{sec.truncate_output(proc.stderr)}"
            )
        except Exception as exc:
            sec.audit("run_command", args, f"err:{exc}", int((time.monotonic() - t0) * 1000))
            raise

    @mcp.tool()
    def run_wsl_command(
        argv: list[str],
        cwd: str = ".",
        distro: str | None = None,
        timeout_sec: int = 15,
    ) -> str:
        """L2 exec: Run an allowlisted command inside WSL mapped to a safe workspace cwd.

        Keep synchronous commands fast (<15s) to avoid Gemini's 20s hard timeout;
        use manage_background_task for longer runs.
        """
        t0 = time.monotonic()
        args = {"argv": argv, "cwd": cwd, "distro": distro, "timeout_sec": timeout_sec}
        try:
            sec.check_kill_switch()
            wsl_bin = shutil.which("wsl")
            if not wsl_bin:
                raise FileNotFoundError("wsl.exe not found on this Windows machine.")
            cleaned_argv = sec.validate_command(argv, is_wsl=True)
            safe_cwd = sec.resolve_safe_path(cwd)
            if not safe_cwd.is_dir():
                raise NotADirectoryError(f"cwd is not a directory: {safe_cwd}")
            wsl_cwd = sec.windows_to_wsl_path(safe_cwd)

            wsl_cmd: list[str] = [wsl_bin]
            if distro:
                if any(ch in distro for ch in ("\x00", "/", "\\", " ")):
                    raise ValueError(f"Invalid WSL distro name: {distro}")
                wsl_cmd.extend(["-d", distro])
            wsl_cmd.extend(["--cd", wsl_cwd, "--", *cleaned_argv])

            bounded_timeout = max(1, min(timeout_sec, sec.max_timeout_sec))
            wsl_env = {**os.environ, "WSL_UTF8": "1"}
            proc = subprocess.run(
                wsl_cmd,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=bounded_timeout,
                env=wsl_env,
            )
            sec.audit(
                "run_wsl_command",
                args,
                f"rc:{proc.returncode}",
                int((time.monotonic() - t0) * 1000),
            )
            return (
                f"Exit Code: {proc.returncode} (WSL cwd: {wsl_cwd})\n"
                f"--- STDOUT ---\n{sec.truncate_output(proc.stdout)}\n"
                f"--- STDERR ---\n{sec.truncate_output(proc.stderr)}"
            )
        except Exception as exc:
            sec.audit(
                "run_wsl_command",
                args,
                f"err:{exc}",
                int((time.monotonic() - t0) * 1000),
            )
            raise

    @mcp.tool()
    def manage_background_task(
        action: str,
        task_id: str | None = None,
        argv: list[str] | None = None,
        cwd: str = ".",
        tail_lines: int = 80,
    ) -> str:
        """L2 exec: Start, list, inspect logs, or kill long-running allowlisted tasks."""
        t0 = time.monotonic()
        args: dict[str, Any] = {
            "action": action,
            "task_id": task_id,
            "argv": argv,
            "cwd": cwd,
            "tail_lines": tail_lines,
        }
        try:
            act = action.strip().lower()
            if act == "start":
                sec.check_kill_switch()
                if not argv:
                    raise ValueError("argv is required when action='start'.")
                cleaned_argv = sec.validate_command(argv, is_wsl=False)
                safe_cwd = sec.resolve_safe_path(cwd)
                if not safe_cwd.is_dir():
                    raise NotADirectoryError(f"cwd is not a directory: {safe_cwd}")
                task = mgr.start(cleaned_argv, safe_cwd)
                sec.audit("manage_background_task", args, f"started:{task.task_id}", int((time.monotonic() - t0) * 1000))
                return (
                    f"Started background task:\n"
                    f"  task_id: {task.task_id}\n"
                    f"  pid: {task.process.pid}\n"
                    f"  cwd: {task.cwd}\n"
                    f"  log: {task.log_path}"
                )

            if act == "list":
                with mgr._lock:
                    items = list(mgr.tasks.values())
                if not items:
                    out = "No background tasks recorded in this session."
                else:
                    rows = [
                        f"{t.task_id} | PID {t.process.pid} | {mgr._status_str(t)} | {t.started_at} | {' '.join(t.argv)}"
                        for t in items
                    ]
                    out = "\n".join(rows)
                sec.audit("manage_background_task", args, "ok", int((time.monotonic() - t0) * 1000))
                return sec.truncate_output(out)

            if act in {"status", "logs"}:
                if not task_id:
                    raise ValueError(f"task_id is required when action='{act}'.")
                with mgr._lock:
                    task = mgr.tasks.get(task_id)
                if task is None:
                    raise KeyError(f"Unknown task_id: {task_id}")
                lines_to_read = 20 if act == "status" else tail_lines
                tail = mgr._tail_log(task.log_path, lines_to_read)
                out = (
                    f"task_id: {task.task_id}\n"
                    f"status: {mgr._status_str(task)}\n"
                    f"pid: {task.process.pid}\n"
                    f"cmd: {' '.join(task.argv)}\n"
                    f"cwd: {task.cwd}\n"
                    f"--- LOG TAIL ---\n{tail}"
                )
                sec.audit("manage_background_task", args, "ok", int((time.monotonic() - t0) * 1000))
                return sec.truncate_output(out)

            if act == "kill":
                # Kill must remain available even when kill switch is active!
                if not task_id:
                    raise ValueError("task_id is required when action='kill'.")
                res = mgr.kill(task_id)
                sec.audit("manage_background_task", args, "killed", int((time.monotonic() - t0) * 1000))
                return res

            raise ValueError(
                f"Unsupported action '{action}'. Expected one of: start, list, status, logs, kill."
            )
        except Exception as exc:
            sec.audit("manage_background_task", args, f"err:{exc}", int((time.monotonic() - t0) * 1000))
            raise

    return mgr
