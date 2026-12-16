"""L1 system, hardware, GPU, and process status tools."""

from __future__ import annotations

import platform
import shutil
import subprocess
import time

import psutil
from mcp.server.mcpserver import MCPServer

from security import SecurityManager


def register_sys_tools(mcp: MCPServer, sec: SecurityManager) -> None:
    """Register L1 system status inspection tools."""

    @mcp.tool()
    def get_system_status(include_processes: bool = True, top_n: int = 10) -> str:
        """L1 read-only: Inspect CPU, RAM, disk, GPU (nvidia-smi), kill switch, and top processes."""
        t0 = time.monotonic()
        args = {"include_processes": include_processes, "top_n": top_n}
        try:
            cpu_pct = psutil.cpu_percent(interval=0.1)
            vm = psutil.virtual_memory()
            ws_root = sec.allowed_roots[0]
            disk = psutil.disk_usage(str(ws_root))

            lines: list[str] = [
                f"Host: {platform.node()} ({platform.system()} {platform.release()})",
                f"Kill Switch: {'ACTIVE' if sec.is_kill_switch_active() else 'OFF'} ({sec.kill_switch_file})",
                f"Allowed Roots: {', '.join(str(r) for r in sec.allowed_roots)}",
                f"CPU: {cpu_pct:.1f}% ({psutil.cpu_count(logical=True)} logical cores)",
                (
                    f"RAM: {vm.used / (1024**3):.2f} / {vm.total / (1024**3):.2f} GiB "
                    f"({vm.percent:.1f}%)"
                ),
                (
                    f"Disk ({ws_root.drive or ws_root}): "
                    f"{disk.used / (1024**3):.1f} / {disk.total / (1024**3):.1f} GiB "
                    f"({disk.percent:.1f}% used, {disk.free / (1024**3):.1f} GiB free)"
                ),
            ]

            nvidia_smi = shutil.which("nvidia-smi")
            if nvidia_smi:
                try:
                    gpu_proc = subprocess.run(
                        [
                            nvidia_smi,
                            "--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                            "--format=csv,noheader",
                        ],
                        shell=False,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=5,
                    )
                    if gpu_proc.returncode == 0 and gpu_proc.stdout.strip():
                        lines.append("--- GPU (nvidia-smi) ---")
                        for row in gpu_proc.stdout.strip().splitlines():
                            lines.append(f"  {row}")
                except Exception as gpu_exc:
                    lines.append(f"--- GPU: unavailable ({gpu_exc}) ---")

            if include_processes:
                limit = max(1, min(top_n, 25))
                procs: list[tuple[float, str]] = []
                for p in psutil.process_iter(["pid", "name", "memory_info"]):
                    try:
                        info = p.info
                        mem_mb = (
                            info["memory_info"].rss / (1024**2)
                            if info.get("memory_info")
                            else 0.0
                        )
                        procs.append(
                            (mem_mb, f"  PID {info['pid']:>6} | {mem_mb:7.1f} MB | {info.get('name', '?')}")
                        )
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                procs.sort(key=lambda item: item[0], reverse=True)
                lines.append(f"--- Top {limit} Processes (by RSS) ---")
                lines.extend(line for _, line in procs[:limit])

            sec.audit("get_system_status", args, "ok", int((time.monotonic() - t0) * 1000))
            return sec.truncate_output("\n".join(lines))
        except Exception as exc:
            sec.audit("get_system_status", args, f"err:{exc}", int((time.monotonic() - t0) * 1000))
            raise
