"""Security sandbox, command allowlist, kill switch, and audit tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from security import BASE_DIR, SecurityManager


@pytest.fixture()
def sec(tmp_path: Path) -> SecurityManager:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    protected_cfg = workspace / "protected.yaml"
    protected_cfg.write_text("secret: true\n", encoding="utf-8")
    scripts_dir = workspace / "scripts"
    scripts_dir.mkdir()

    cfg = {
        "workspace": {
            "allowed_roots": [str(workspace)],
            "protected_paths": [str(protected_cfg), str(scripts_dir)],
            "sensitive_dir_names": [".ssh", ".gnupg", ".aws", "Chrome"],
            "sensitive_file_patterns": [".env", ".env.*", "*.pem", "*.key", "id_rsa*", "oauth_state.json*"],
        },
        "security": {
            "kill_switch_file": str(tmp_path / ".mcp_kill_switch"),
            "audit_log": str(tmp_path / "logs" / "audit.jsonl"),
            "max_file_write_bytes": 1024,
            "max_output_chars": 200,
            "default_timeout_sec": 10,
            "max_timeout_sec": 30,
        },
        "execution": {
            "allowed_binaries": ["git", "python", "pytest"],
            "wsl_allowed_binaries": ["git", "python3", "rm", "ls"],
            "dangerous_tokens": ["--force", "-rf", "Remove-Item", "format"],
            "blocked_subcommands": {
                "git": [["push", "-f"], ["push", "--force"], ["reset", "--hard"]],
                "rm": [["-rf"], ["-r", "-f"]],
            },
        },
        "oauth": {
            "allowed_redirect_hosts": ["vertexaisearch.cloud.google.com", "localhost"],
            "access_token_ttl_sec": 3600,
            "refresh_token_ttl_sec": 86400,
            "auth_code_ttl_sec": 300,
        },
    }
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return SecurityManager(cfg_path)


def test_path_jail_blocks_traversal_and_outside(sec: SecurityManager, tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("nope", encoding="utf-8")

    with pytest.raises(PermissionError, match="outside allowed workspace"):
        sec.resolve_safe_path("../outside.txt")

    with pytest.raises(PermissionError, match="outside allowed workspace"):
        sec.resolve_safe_path(r"C:\Windows\System32\drivers\etc\hosts")


def test_path_jail_blocks_symlink_escape(sec: SecurityManager, tmp_path: Path) -> None:
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    secret = outside_dir / "secret.txt"
    secret.write_text("top-secret", encoding="utf-8")

    link_path = sec.allowed_roots[0] / "escape_link"
    try:
        link_path.symlink_to(outside_dir, target_is_directory=True)
    except OSError:
        import subprocess
        res = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(outside_dir)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            pytest.skip("Neither symlink nor NTFS junction creation is permitted")

    with pytest.raises(PermissionError):
        sec.resolve_safe_path("escape_link/secret.txt")


def test_sensitive_and_self_modification_blocked(sec: SecurityManager) -> None:
    for sensitive in [
        ".env",
        ".env.local",
        "keys/id_rsa",
        "certs/server.pem",
        ".ssh/config",
        "logs/oauth_state.json",
    ]:
        with pytest.raises(PermissionError, match="sensitive path"):
            sec.resolve_safe_path(sensitive)

    # Protected file and scripts dir can be read, but never written
    prot = sec.resolve_safe_path("protected.yaml", for_write=False)
    assert prot.name == "protected.yaml"
    with pytest.raises(PermissionError, match="Self-modification denied"):
        sec.resolve_safe_path("protected.yaml", for_write=True)
    with pytest.raises(PermissionError, match="Self-modification denied"):
        sec.resolve_safe_path("scripts/start.ps1", for_write=True)


def test_default_config_protects_oauth_state_and_scripts() -> None:
    real_sec = SecurityManager()
    assert real_sec.is_sensitive_path(BASE_DIR / "logs" / "oauth_state.json")
    assert real_sec.is_sensitive_path(BASE_DIR / "logs" / "oauth_state.tmp")
    assert real_sec.is_protected_path((BASE_DIR / "scripts" / "install_autostart.ps1").resolve())
    assert real_sec.is_protected_path((BASE_DIR / "logs" / "audit.jsonl").resolve())
    assert real_sec.is_protected_path((BASE_DIR / "tools" / "evil_plugin.py").resolve())
    assert real_sec.is_protected_path((BASE_DIR / "pyproject.toml").resolve())


def test_command_allowlist_and_dangerous_blocking(sec: SecurityManager) -> None:
    assert sec.validate_command(["python", "--version"]) == ["python", "--version"]
    assert sec.validate_command(["git", "status"]) == ["git", "status"]

    with pytest.raises(PermissionError, match="allowlist"):
        sec.validate_command(["powershell", "-Command", "whoami"])

    with pytest.raises(PermissionError, match="bare command name"):
        sec.validate_command([r"C:\Windows\System32\cmd.exe"])

    with pytest.raises(PermissionError, match="dangerous token"):
        sec.validate_command(["git", "push", "--force"])

    with pytest.raises(PermissionError, match="dangerous subcommand"):
        sec.validate_command(["git", "reset", "--hard"])

    with pytest.raises(PermissionError, match="Blocked dangerous"):
        sec.validate_command(["rm", "-rfv", "./build"], is_wsl=True)


def test_kill_switch_truncation_and_audit_redaction(sec: SecurityManager) -> None:
    sec.check_kill_switch()
    sec.kill_switch_file.write_text("active", encoding="utf-8")
    assert sec.is_kill_switch_active()
    with pytest.raises(PermissionError, match="kill switch"):
        sec.check_kill_switch()

    long_text = "A" * 150 + "B" * 150
    truncated = sec.truncate_output(long_text)
    assert len(truncated) < len(long_text)
    assert "truncated" in truncated
    assert truncated.startswith("AAAA") and truncated.endswith("BBBB")

    sec.audit("write_file", {"path": "a.py", "content": "print(1)", "api_token": "xyz"}, "ok", 12)
    lines = sec.audit_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["args"]["api_token"] == "***REDACTED***"
    assert rec["args"]["content"] == "<text:8 chars>"
