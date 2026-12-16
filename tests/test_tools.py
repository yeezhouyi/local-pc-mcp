"""Functional tests for L1 and L2 MCP tools."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml
from mcp.server.mcpserver import MCPServer

from security import SecurityManager
from tools import register_exec_tools, register_fs_tools, register_sys_tools
from tools.exec_tools import BackgroundTaskManager


@pytest.fixture()
def tool_env(tmp_path: Path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "hello.py").write_text("def greet():\n    return 'hello'\n", encoding="utf-8")
    (workspace / ".env").write_text("SECRET=123\n", encoding="utf-8")
    sub = workspace / "sub"
    sub.mkdir()
    (sub / "notes.txt").write_text("line1\nneedle here\nline3\n", encoding="utf-8")

    cfg = {
        "workspace": {
            "allowed_roots": [str(workspace)],
            "protected_paths": [],
            "sensitive_dir_names": [".ssh"],
            "sensitive_file_patterns": [".env", ".env.*"],
        },
        "security": {
            "kill_switch_file": str(tmp_path / ".mcp_kill_switch"),
            "audit_log": str(tmp_path / "logs" / "audit.jsonl"),
            "max_file_write_bytes": 1024 * 100,
            "max_output_chars": 8000,
            "default_timeout_sec": 15,
            "max_timeout_sec": 30,
        },
        "execution": {
            "allowed_binaries": ["python", "git"],
            "wsl_allowed_binaries": ["python3"],
            "dangerous_tokens": ["--force"],
            "blocked_subcommands": {},
        },
        "oauth": {"allowed_redirect_hosts": ["localhost"]},
    }
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")

    sec = SecurityManager(cfg_path)
    mcp = MCPServer("TestTools")
    register_fs_tools(mcp, sec)
    register_sys_tools(mcp, sec)
    mgr = register_exec_tools(mcp, sec, BackgroundTaskManager(logs_dir=tmp_path / "logs" / "tasks"))
    return mcp, sec, workspace, mgr


async def _call_tool(mcp: MCPServer, name: str, args: dict) -> str:
    result = await mcp.call_tool(name, args)
    if getattr(result, "is_error", False):
        blocks = getattr(result, "content", [])
        raise RuntimeError("\n".join(getattr(b, "text", str(b)) for b in blocks))
    blocks = getattr(result, "content", result)
    return "\n".join(getattr(b, "text", str(b)) for b in blocks)


@pytest.mark.asyncio
async def test_fs_tools_read_search_write_patch(tool_env) -> None:
    mcp, sec, workspace, _mgr = tool_env

    listing = await _call_tool(mcp, "list_directory", {"path": "."})
    assert "hello.py" in listing
    assert ".env" not in listing

    content = await _call_tool(mcp, "read_file", {"path": "hello.py", "start_line": 1, "end_line": 2})
    assert "1: def greet():" in content
    assert "2:     return 'hello'" in content

    search_out = await _call_tool(mcp, "search_files", {"query": "needle", "path": "."})
    assert "notes.txt:2: needle here" in search_out

    write_out = await _call_tool(
        mcp, "write_file", {"path": "new_dir/sample.txt", "content": "alpha\nbeta\n", "overwrite": False}
    )
    assert "Wrote" in write_out
    assert (workspace / "new_dir" / "sample.txt").exists()

    # Overwrite=False must fail on existing file
    with pytest.raises(Exception):
        await _call_tool(
            mcp, "write_file", {"path": "new_dir/sample.txt", "content": "x", "overwrite": False}
        )

    patch_out = await _call_tool(
        mcp,
        "apply_patch",
        {"path": "new_dir/sample.txt", "target": "beta", "replacement": "gamma"},
    )
    assert "-beta" in patch_out and "+gamma" in patch_out
    assert "gamma" in (workspace / "new_dir" / "sample.txt").read_text(encoding="utf-8")

    # Kill switch blocks write_file
    sec.kill_switch_file.write_text("on", encoding="utf-8")
    with pytest.raises(Exception):
        await _call_tool(
            mcp, "write_file", {"path": "blocked.txt", "content": "nope", "overwrite": True}
        )


@pytest.mark.asyncio
async def test_sys_and_exec_and_background_task(tool_env) -> None:
    mcp, sec, _workspace, _mgr = tool_env

    status = await _call_tool(mcp, "get_system_status", {"include_processes": True, "top_n": 3})
    assert "Kill Switch: OFF" in status
    assert "CPU:" in status and "RAM:" in status

    cmd_out = await _call_tool(
        mcp,
        "run_command",
        {"argv": ["python", "-c", "print('hello_from_mcp')"], "cwd": "."},
    )
    assert "Exit Code: 0" in cmd_out
    assert "hello_from_mcp" in cmd_out

    # Start a sleeping background task, inspect, then activate kill switch and verify kill STILL works
    start_out = await _call_tool(
        mcp,
        "manage_background_task",
        {
            "action": "start",
            "argv": ["python", "-c", "import time; print('bg_started', flush=True); time.sleep(30)"],
            "cwd": ".",
        },
    )
    assert "task_id:" in start_out
    task_id = [ln.split(":", 1)[1].strip() for ln in start_out.splitlines() if "task_id:" in ln][0]

    list_out = await _call_tool(mcp, "manage_background_task", {"action": "list"})
    assert task_id in list_out

    sec.kill_switch_file.write_text("active", encoding="utf-8")
    kill_out = await _call_tool(
        mcp, "manage_background_task", {"action": "kill", "task_id": task_id}
    )
    assert f"Killed task {task_id}" in kill_out or "already exited" in kill_out
