"""Security sandbox, kill switch, command allowlisting, and audit logging."""

from __future__ import annotations

import fnmatch
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import yaml

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.yaml"
EXAMPLE_CONFIG_PATH = BASE_DIR / "config.example.yaml"

_REDACT_KEY_MARKERS = ("token", "secret", "passphrase", "password", "authorization")


def _resolve_config_path(raw: str) -> Path:
    """Resolve an absolute or BASE_DIR-relative path from config.yaml."""
    p = Path(raw).expanduser()
    return (p if p.is_absolute() else (BASE_DIR / p)).resolve()


class SecurityManager:
    """Enforces path jail, sensitive path blocking, command allowlists, kill switch, and audit logs."""

    def __init__(self, config_path: Path | str | None = None) -> None:
        if config_path is not None:
            cfg_path = Path(config_path).resolve()
        elif DEFAULT_CONFIG_PATH.exists():
            cfg_path = DEFAULT_CONFIG_PATH
        else:
            cfg_path = EXAMPLE_CONFIG_PATH
        self.config_path = cfg_path
        with cfg_path.open("r", encoding="utf-8") as f:
            self.config: dict[str, Any] = yaml.safe_load(f) or {}

        ws = self.config.get("workspace", {})
        raw_roots = ws.get("allowed_roots") or [str(BASE_DIR / "workspace")]
        self.allowed_roots: list[Path] = [_resolve_config_path(p) for p in raw_roots]
        self.protected_paths: list[Path] = [
            _resolve_config_path(p) for p in ws.get("protected_paths", [])
        ]
        self.sensitive_dir_names: set[str] = {
            name.lower() for name in ws.get("sensitive_dir_names", [])
        }
        self.sensitive_file_patterns: list[str] = [
            pat.lower() for pat in ws.get("sensitive_file_patterns", [])
        ]

        sec = self.config.get("security", {})
        self.kill_switch_file: Path = Path(
            sec.get("kill_switch_file", "~/.mcp_kill_switch")
        ).expanduser()
        raw_audit = Path(sec.get("audit_log", "logs/audit.jsonl"))
        self.audit_log: Path = (
            raw_audit if raw_audit.is_absolute() else (BASE_DIR / raw_audit)
        )
        self.max_file_write_bytes: int = int(sec.get("max_file_write_bytes", 2_097_152))
        self.max_output_chars: int = int(sec.get("max_output_chars", 8000))
        self.default_timeout_sec: int = int(sec.get("default_timeout_sec", 60))
        self.max_timeout_sec: int = int(sec.get("max_timeout_sec", 300))

        exe = self.config.get("execution", {})
        self.allowed_binaries: set[str] = {
            b.lower() for b in exe.get("allowed_binaries", [])
        }
        self.wsl_allowed_binaries: set[str] = {
            b.lower() for b in exe.get("wsl_allowed_binaries", [])
        }
        self.dangerous_tokens: set[str] = {
            t.lower() for t in exe.get("dangerous_tokens", [])
        }
        self.blocked_subcommands: dict[str, list[list[str]]] = {
            k.lower(): [[tok.lower() for tok in seq] for seq in seqs]
            for k, seqs in exe.get("blocked_subcommands", {}).items()
        }

        oauth = self.config.get("oauth", {})
        self.allowed_redirect_hosts: set[str] = {
            h.lower() for h in oauth.get("allowed_redirect_hosts", [])
        }
        self.access_token_ttl_sec: int = int(oauth.get("access_token_ttl_sec", 3600))
        self.refresh_token_ttl_sec: int = int(oauth.get("refresh_token_ttl_sec", 604800))
        self.auth_code_ttl_sec: int = int(oauth.get("auth_code_ttl_sec", 300))

        self._audit_lock = threading.Lock()

    def is_kill_switch_active(self) -> bool:
        """Return True when the local kill switch file exists."""
        return self.kill_switch_file.exists()

    def check_kill_switch(self) -> None:
        """Raise PermissionError if the local kill switch file is present."""
        if self.is_kill_switch_active():
            raise PermissionError(
                f"MCP kill switch is active ({self.kill_switch_file}). "
                "Write and execution tools are temporarily blocked."
            )

    def _is_within_allowed_roots(self, resolved_path: Path) -> bool:
        return any(resolved_path.is_relative_to(root) for root in self.allowed_roots)

    def is_sensitive_path(self, path: Path) -> bool:
        """Return True if any path component or filename matches sensitive rules."""
        lower_parts = [part.lower() for part in path.parts]
        if any(part in self.sensitive_dir_names for part in lower_parts):
            return True
        name_lower = path.name.lower()
        return any(fnmatch.fnmatch(name_lower, pat) for pat in self.sensitive_file_patterns)

    def is_protected_path(self, resolved_path: Path) -> bool:
        """Return True if path is protected from MCP self-modification."""
        return any(
            resolved_path == prot or resolved_path.is_relative_to(prot)
            for prot in self.protected_paths
        )

    def resolve_safe_path(
        self,
        raw_path: str,
        *,
        for_write: bool = False,
        default_root_if_relative: bool = True,
    ) -> Path:
        """Resolve a user-supplied path inside allowed_roots and reject escapes or sensitive files."""
        if not raw_path or not isinstance(raw_path, str):
            raise ValueError("Path must be a non-empty string.")
        if "\x00" in raw_path:
            raise ValueError("Path contains null bytes.")

        candidate = Path(raw_path).expanduser()
        if not candidate.is_absolute():
            if not default_root_if_relative:
                raise ValueError(f"Relative path not allowed here: {raw_path}")
            candidate = self.allowed_roots[0] / candidate

        # Resolve symlinks on existing ancestors as well as the final target
        resolved = candidate.resolve(strict=False)
        if not self._is_within_allowed_roots(resolved):
            raise PermissionError(f"Access denied outside allowed workspace: {resolved}")

        # Also inspect the nearest existing parent to prevent symlinked parent escapes
        probe = candidate
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        if probe.exists():
            resolved_probe = probe.resolve(strict=True)
            if not self._is_within_allowed_roots(resolved_probe):
                raise PermissionError(
                    f"Access denied: symlink parent resolves outside workspace: {resolved_probe}"
                )

        if self.is_sensitive_path(candidate) or self.is_sensitive_path(resolved):
            raise PermissionError(f"Access denied to sensitive path: {resolved}")

        if for_write and self.is_protected_path(resolved):
            raise PermissionError(
                f"Self-modification denied: {resolved} is protected by server policy."
            )

        return resolved

    def validate_command(self, argv: list[str], *, is_wsl: bool = False) -> list[str]:
        """Validate argv against binary allowlist and dangerous token/subcommand rules."""
        if not isinstance(argv, list) or not argv:
            raise ValueError("argv must be a non-empty list of strings.")
        cleaned: list[str] = []
        for item in argv:
            if not isinstance(item, str) or "\x00" in item:
                raise ValueError("All argv items must be valid strings without null bytes.")
            cleaned.append(item)

        exe_raw = cleaned[0]
        if "/" in exe_raw or "\\" in exe_raw:
            raise PermissionError(
                f"Executable must be a bare command name without path separators: {exe_raw}"
            )

        exe_norm = exe_raw.lower()
        if not is_wsl and exe_norm.endswith(".exe"):
            exe_norm = exe_norm[:-4]

        allowlist = self.wsl_allowed_binaries if is_wsl else self.allowed_binaries
        if exe_norm not in allowlist:
            mode = "WSL" if is_wsl else "Windows"
            raise PermissionError(
                f"Binary '{exe_raw}' is not in the {mode} allowlist: {sorted(allowlist)}"
            )

        lower_args = [tok.lower() for tok in cleaned[1:]]
        for tok in lower_args:
            if tok in self.dangerous_tokens:
                raise PermissionError(f"Blocked dangerous token '{tok}' in argv.")
            # Catch combined short flags containing both r and f for rm (e.g. -rfv)
            if exe_norm == "rm" and tok.startswith("-") and not tok.startswith("--"):
                if "r" in tok and "f" in tok:
                    raise PermissionError(f"Blocked dangerous rm flags '{tok}'.")

        for seq in self.blocked_subcommands.get(exe_norm, []):
            if all(req in lower_args for req in seq):
                raise PermissionError(
                    f"Blocked dangerous subcommand for '{exe_norm}': {' '.join(seq)}"
                )

        return cleaned

    @staticmethod
    def windows_to_wsl_path(win_path: Path) -> str:
        """Convert a resolved Windows path (e.g. C:\\Users\\...) into /mnt/c/Users/..."""
        resolved = win_path.resolve(strict=False)
        drive = resolved.drive.rstrip(":").lower()
        if not drive or len(drive) != 1:
            raise ValueError(f"Cannot convert non-drive path to WSL path: {resolved}")
        tail = "/".join(resolved.parts[1:])
        return f"/mnt/{drive}/{tail}" if tail else f"/mnt/{drive}"

    def truncate_output(self, text: str, limit: int | None = None) -> str:
        """Truncate long output preserving both head and tail."""
        max_chars = limit if limit is not None else self.max_output_chars
        if len(text) <= max_chars:
            return text
        half = max_chars // 2
        omitted = len(text) - max_chars
        return f"{text[:half]}\n\n... [truncated {omitted} chars] ...\n\n{text[-half:]}"

    def _redact_args(self, args: Any) -> Any:
        if isinstance(args, dict):
            redacted: dict[str, Any] = {}
            for k, v in args.items():
                k_lower = str(k).lower()
                if any(marker in k_lower for marker in _REDACT_KEY_MARKERS):
                    redacted[k] = "***REDACTED***"
                elif k_lower in {"content", "target", "replacement"} and isinstance(v, str):
                    redacted[k] = f"<text:{len(v)} chars>"
                else:
                    redacted[k] = self._redact_args(v)
            return redacted
        if isinstance(args, list):
            return [self._redact_args(item) for item in args[:30]]
        if isinstance(args, str) and len(args) > 300:
            return args[:300] + "..."
        return args

    def audit(self, tool: str, args: dict[str, Any], status: str, duration_ms: int) -> None:
        """Append a structured audit record to logs/audit.jsonl."""
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "tool": tool,
            "args": self._redact_args(args),
            "status": status,
            "duration_ms": duration_ms,
        }
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._audit_lock:
            self.audit_log.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log.open("a", encoding="utf-8") as f:
                f.write(line)
