"""L1/L2 filesystem and code search tools."""

from __future__ import annotations

import difflib
import fnmatch
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from security import SecurityManager

_DEFAULT_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"}


def _audit_call(sec: SecurityManager, tool: str, args: dict[str, Any], t0: float, status: str) -> None:
    sec.audit(tool, args, status, int((time.monotonic() - t0) * 1000))


def register_fs_tools(mcp: MCPServer, sec: SecurityManager) -> None:
    """Register filesystem inspection, search, write, and patch tools."""

    @mcp.tool()
    def list_directory(
        path: str = ".",
        max_depth: int = 2,
        max_entries: int = 200,
        include_hidden: bool = False,
    ) -> str:
        """L1 read-only: List files and subdirectories within the allowed workspace."""
        t0 = time.monotonic()
        args = {
            "path": path,
            "max_depth": max_depth,
            "max_entries": max_entries,
            "include_hidden": include_hidden,
        }
        try:
            target = sec.resolve_safe_path(path)
            if not target.exists():
                raise FileNotFoundError(f"Directory does not exist: {target}")
            if not target.is_dir():
                raise NotADirectoryError(f"Path is not a directory: {target}")

            depth_limit = max(1, min(max_depth, 6))
            entry_limit = max(1, min(max_entries, 500))
            lines: list[str] = [f"Directory: {target}"]
            count = 0
            truncated = False

            def walk(current: Path, depth: int) -> None:
                nonlocal count, truncated
                if depth > depth_limit or truncated:
                    return
                try:
                    children = sorted(
                        current.iterdir(),
                        key=lambda p: (not p.is_dir(), p.name.lower()),
                    )
                except PermissionError:
                    lines.append(f"{'  ' * depth}[permission denied]")
                    return

                for child in children:
                    if count >= entry_limit:
                        truncated = True
                        return
                    name = child.name
                    if not include_hidden and (
                        name.startswith(".") or name in _DEFAULT_SKIP_DIRS
                    ):
                        continue
                    if sec.is_sensitive_path(child):
                        continue
                    # Prevent following symlinks pointing outside workspace
                    try:
                        resolved_child = child.resolve(strict=False)
                        if not sec._is_within_allowed_roots(resolved_child):
                            continue
                    except OSError:
                        continue

                    indent = "  " * depth
                    if child.is_dir():
                        lines.append(f"{indent}{name}/")
                        count += 1
                        if depth < depth_limit:
                            walk(child, depth + 1)
                    else:
                        try:
                            size = child.stat().st_size
                            lines.append(f"{indent}{name} ({size} B)")
                        except OSError:
                            lines.append(f"{indent}{name}")
                        count += 1

            walk(target, 1)
            if truncated:
                lines.append(f"... [truncated at {entry_limit} entries]")

            _audit_call(sec, "list_directory", args, t0, "ok")
            return sec.truncate_output("\n".join(lines))
        except Exception as exc:
            _audit_call(sec, "list_directory", args, t0, f"err:{exc}")
            raise

    @mcp.tool()
    def read_file(path: str, start_line: int = 1, end_line: int = 200) -> str:
        """L1 read-only: Read a UTF-8 text file slice by 1-based line numbers."""
        t0 = time.monotonic()
        args = {"path": path, "start_line": start_line, "end_line": end_line}
        try:
            target = sec.resolve_safe_path(path)
            if not target.exists():
                raise FileNotFoundError(f"File does not exist: {target}")
            if not target.is_file():
                raise IsADirectoryError(f"Path is not a file: {target}")

            with target.open("rb") as fb:
                head = fb.read(4096)
                if b"\x00" in head:
                    raise ValueError(f"Binary file cannot be read as text: {target}")

            text = target.read_text(encoding="utf-8", errors="replace")
            all_lines = text.splitlines()
            total = len(all_lines)
            s = max(1, start_line)
            e = max(s, min(end_line, s + 800 - 1))
            sliced = all_lines[s - 1 : e]
            body = "\n".join(f"{idx}: {line}" for idx, line in enumerate(sliced, start=s))
            header = f"File: {target} | Total lines: {total} | Showing L{s}-L{min(e, total)}"
            result = f"{header}\n{body}" if body else f"{header}\n[empty range]"

            _audit_call(sec, "read_file", args, t0, "ok")
            return sec.truncate_output(result)
        except Exception as exc:
            _audit_call(sec, "read_file", args, t0, f"err:{exc}")
            raise

    @mcp.tool()
    def search_files(
        query: str,
        path: str = ".",
        file_glob: str = "*",
        is_regex: bool = False,
        case_sensitive: bool = False,
        max_results: int = 50,
    ) -> str:
        """L1 read-only: Search text or regex across files in the allowed workspace."""
        t0 = time.monotonic()
        args = {
            "query": query,
            "path": path,
            "file_glob": file_glob,
            "is_regex": is_regex,
            "case_sensitive": case_sensitive,
            "max_results": max_results,
        }
        try:
            if not query:
                raise ValueError("query must not be empty.")
            root = sec.resolve_safe_path(path)
            if not root.exists():
                raise FileNotFoundError(f"Search path does not exist: {root}")
            limit = max(1, min(max_results, 200))

            rg_bin = shutil.which("rg")
            if rg_bin:
                cmd = [
                    rg_bin,
                    "--line-number",
                    "--no-heading",
                    "--max-columns",
                    "250",
                    "--max-count",
                    str(limit),
                    "--glob",
                    "!.git/**",
                    "--glob",
                    "!.venv/**",
                    "--glob",
                    "!node_modules/**",
                    "--glob",
                    "!.env*",
                    "--glob",
                    "!*.pem",
                    "--glob",
                    "!*.key",
                ]
                if file_glob and file_glob != "*":
                    cmd.extend(["--glob", file_glob])
                if not is_regex:
                    cmd.append("--fixed-strings")
                if not case_sensitive:
                    cmd.append("--ignore-case")
                cmd.extend(["--", query, str(root)])
                proc = subprocess.run(
                    cmd,
                    shell=False,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=20,
                )
                lines = [ln for ln in proc.stdout.splitlines() if ln.strip()][:limit]
                output = "\n".join(lines) if lines else "No matches found."
                _audit_call(sec, "search_files", args, t0, "ok")
                return sec.truncate_output(output)

            flags = 0 if case_sensitive else re.IGNORECASE
            pattern = re.compile(query if is_regex else re.escape(query), flags)
            matches: list[str] = []

            def scan_file(fpath: Path) -> None:
                if len(matches) >= limit or sec.is_sensitive_path(fpath):
                    return
                if file_glob and file_glob != "*" and not fnmatch.fnmatch(fpath.name, file_glob):
                    return
                try:
                    resolved_f = fpath.resolve(strict=False)
                    if not sec._is_within_allowed_roots(resolved_f):
                        return
                    if fpath.stat().st_size > 2_097_152:
                        return
                    with fpath.open("rb") as fb:
                        if b"\x00" in fb.read(2048):
                            return
                    text = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    return

                rel = fpath.relative_to(root) if root.is_dir() else fpath.name
                for lineno, line in enumerate(text.splitlines(), start=1):
                    if pattern.search(line):
                        snippet = line[:240]
                        matches.append(f"{rel}:{lineno}: {snippet}")
                        if len(matches) >= limit:
                            return

            if root.is_file():
                scan_file(root)
            else:
                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames[:] = [
                        d
                        for d in sorted(dirnames)
                        if d not in _DEFAULT_SKIP_DIRS
                        and not sec.is_sensitive_path(Path(dirpath) / d)
                        and sec._is_within_allowed_roots((Path(dirpath) / d).resolve(strict=False))
                    ]
                    for fname in sorted(filenames):
                        scan_file(Path(dirpath) / fname)
                        if len(matches) >= limit:
                            break
                    if len(matches) >= limit:
                        break

            output = "\n".join(matches) if matches else "No matches found."
            _audit_call(sec, "search_files", args, t0, "ok")
            return sec.truncate_output(output)
        except Exception as exc:
            _audit_call(sec, "search_files", args, t0, f"err:{exc}")
            raise

    @mcp.tool()
    def write_file(path: str, content: str, overwrite: bool = False) -> str:
        """L2 write: Create or overwrite a UTF-8 file inside the allowed workspace."""
        t0 = time.monotonic()
        args = {"path": path, "content": content, "overwrite": overwrite}
        try:
            sec.check_kill_switch()
            target = sec.resolve_safe_path(path, for_write=True)
            encoded = content.encode("utf-8")
            if len(encoded) > sec.max_file_write_bytes:
                raise ValueError(
                    f"Content exceeds max_file_write_bytes ({len(encoded)} > {sec.max_file_write_bytes})."
                )
            if target.exists() and not overwrite:
                raise FileExistsError(
                    f"File already exists and overwrite=False: {target}"
                )

            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = target.with_name(f".{target.name}.mcp_tmp")
            tmp_path.write_bytes(encoded)
            tmp_path.replace(target)

            _audit_call(sec, "write_file", args, t0, "ok")
            return f"Wrote {len(encoded)} bytes ({len(content.splitlines())} lines) to {target}"
        except Exception as exc:
            _audit_call(sec, "write_file", args, t0, f"err:{exc}")
            raise

    @mcp.tool()
    def apply_patch(
        path: str,
        target: str,
        replacement: str,
        replace_all: bool = False,
    ) -> str:
        """L2 write: Replace exact text block inside an existing workspace file and return diff."""
        t0 = time.monotonic()
        args = {
            "path": path,
            "target": target,
            "replacement": replacement,
            "replace_all": replace_all,
        }
        try:
            sec.check_kill_switch()
            if not target:
                raise ValueError("target must not be empty.")
            file_path = sec.resolve_safe_path(path, for_write=True)
            if not file_path.exists():
                raise FileNotFoundError(f"File does not exist: {file_path}")

            original = file_path.read_text(encoding="utf-8")
            occurrences = original.count(target)
            if occurrences == 0:
                raise ValueError(f"Target snippet not found in {file_path}.")
            if occurrences > 1 and not replace_all:
                raise ValueError(
                    f"Target snippet matched {occurrences} times in {file_path}. "
                    "Provide more surrounding context or set replace_all=True."
                )

            updated = (
                original.replace(target, replacement)
                if replace_all
                else original.replace(target, replacement, 1)
            )
            if len(updated.encode("utf-8")) > sec.max_file_write_bytes:
                raise ValueError("Patched file exceeds max_file_write_bytes.")

            tmp_path = file_path.with_name(f".{file_path.name}.mcp_tmp")
            tmp_path.write_text(updated, encoding="utf-8")
            tmp_path.replace(file_path)

            diff_lines = list(
                difflib.unified_diff(
                    original.splitlines(),
                    updated.splitlines(),
                    fromfile=f"a/{file_path.name}",
                    tofile=f"b/{file_path.name}",
                    lineterm="",
                    n=2,
                )
            )
            diff_text = "\n".join(diff_lines) if diff_lines else "No net diff."
            _audit_call(sec, "apply_patch", args, t0, "ok")
            return sec.truncate_output(diff_text)
        except Exception as exc:
            _audit_call(sec, "apply_patch", args, t0, f"err:{exc}")
            raise
