"""End-to-end OAuth 2.1 + DCR + PKCE + Streamable HTTP integration tests."""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import yaml

from server import build_http_app, create_server


def _pkce_pair() -> tuple[str, str]:
    verifier = "test_pkce_verifier_string_0123456789_abcdefghijklmnopqrstuvwxyz"
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


@pytest.fixture()
def oauth_app(tmp_path: Path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "demo.txt").write_text("hello oauth\n", encoding="utf-8")

    cfg = {
        "workspace": {
            "allowed_roots": [str(workspace)],
            "protected_paths": [],
            "sensitive_dir_names": [".ssh"],
            "sensitive_file_patterns": [".env"],
        },
        "security": {
            "kill_switch_file": str(tmp_path / ".mcp_kill_switch"),
            "audit_log": str(tmp_path / "logs" / "audit.jsonl"),
            "max_file_write_bytes": 65536,
            "max_output_chars": 8000,
            "default_timeout_sec": 10,
            "max_timeout_sec": 30,
        },
        "execution": {
            "allowed_binaries": ["python"],
            "wsl_allowed_binaries": ["python3"],
            "dangerous_tokens": ["--force"],
            "blocked_subcommands": {},
        },
        "oauth": {
            "allowed_redirect_hosts": [
                "vertexaisearch.cloud.google.com",
                "gemini.google.com",
                "*.googleusercontent.com",
                "*.google.com",
                "localhost",
            ],
            "access_token_ttl_sec": 3600,
            "refresh_token_ttl_sec": 86400,
            "auth_code_ttl_sec": 300,
        },
    }
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")

    public_url = "https://demo-test.trycloudflare.com"
    mcp, sec, _oauth, transport_sec = create_server(
        config_path=cfg_path,
        transport="streamable-http",
        host="127.0.0.1",
        port=8765,
        public_url=public_url,
        enable_auth=True,
        passphrase="correct-horse-battery-staple",
        oauth_state_file=tmp_path / "logs" / "oauth_state.json",
    )
    app = build_http_app(
        mcp,
        sec,
        transport_sec,
        host="127.0.0.1",
        json_response=True,
    )
    return app, public_url


@pytest.mark.asyncio
async def test_full_oauth_pkce_dcr_and_mcp_tool_call(oauth_app) -> None:
    app, public_url = oauth_app
    tunnel_headers = {"Host": "demo-test.trycloudflare.com"}

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url=public_url,
            headers=tunnel_headers,
            follow_redirects=False,
        ) as client:
            # 1. Health check (must not leak local allowed_roots paths)
            health = await client.get("/health")
            assert health.status_code == 200
            health_json = health.json()
            assert health_json["auth_enabled"] is True
            assert "allowed_roots" not in health_json

            # 2. OAuth metadata discovery
            as_meta = await client.get("/.well-known/oauth-authorization-server")
            assert as_meta.status_code == 200
            meta_json = as_meta.json()
            assert meta_json["registration_endpoint"] == f"{public_url}/register"
            assert meta_json["authorization_endpoint"] == f"{public_url}/authorize"
            assert meta_json["token_endpoint"] == f"{public_url}/token"

            pr_root_meta = await client.get("/.well-known/oauth-protected-resource")
            assert pr_root_meta.status_code == 200
            pr_root_json = pr_root_meta.json()
            assert pr_root_json["authorization_servers"] == [public_url]
            assert pr_root_json["resource"] == f"{public_url}/mcp"

            pr_meta = await client.get("/.well-known/oauth-protected-resource/mcp")
            assert pr_meta.status_code == 200

            # 3. Unauthenticated /mcp must return 401
            unauth = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert unauth.status_code == 401
            assert "Bearer" in unauth.headers.get("www-authenticate", "")

            # 4. DCR rejects untrusted redirect hosts (including suffix-spoofing evilgoogle.com)
            for evil_uri in ["https://evil.example.com/cb", "https://evilgoogle.com/cb"]:
                bad_reg = await client.post(
                    "/register",
                    json={
                        "client_name": "EvilApp",
                        "redirect_uris": [evil_uri],
                        "token_endpoint_auth_method": "none",
                    },
                )
                assert bad_reg.status_code == 400

            # 4b. DCR accepts Google subdomain redirects (*.googleusercontent.com)
            sub_reg = await client.post(
                "/register",
                json={
                    "client_name": "GeminiSandbox",
                    "redirect_uris": ["https://oauth-redirect-sandbox.googleusercontent.com/r/test"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert sub_reg.status_code == 201

            # 5. DCR accepts Gemini redirect URI
            good_reg = await client.post(
                "/register",
                json={
                    "client_name": "GeminiWeb",
                    "redirect_uris": ["https://vertexaisearch.cloud.google.com/oauth-redirect"],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert good_reg.status_code == 201
            client_id = good_reg.json()["client_id"]

            # 6. /authorize redirects to /local-approve
            verifier, challenge = _pkce_pair()
            auth_resp = await client.get(
                "/authorize",
                params={
                    "client_id": client_id,
                    "response_type": "code",
                    "redirect_uri": "https://vertexaisearch.cloud.google.com/oauth-redirect",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "xyz_state_123",
                    "scope": "mcp:tools",
                },
            )
            assert auth_resp.status_code == 302
            approve_url = auth_resp.headers["location"]
            assert "/local-approve?req=" in approve_url
            req_id = parse_qs(urlparse(approve_url).query)["req"][0]

            # 7. GET approval page
            page = await client.get("/local-approve", params={"req": req_id})
            assert page.status_code == 200
            assert "GeminiWeb" in page.text

            # 8. Wrong passphrase is rejected with 403
            bad_approve = await client.post(
                "/local-approve",
                data={"req": req_id, "passphrase": "wrong-password", "decision": "approve"},
            )
            assert bad_approve.status_code == 403

            # 9. Correct passphrase redirects back to Gemini with authorization code
            good_approve = await client.post(
                "/local-approve",
                data={
                    "req": req_id,
                    "passphrase": "correct-horse-battery-staple",
                    "decision": "approve",
                },
            )
            assert good_approve.status_code == 302
            cb_loc = good_approve.headers["location"]
            assert cb_loc.startswith("https://vertexaisearch.cloud.google.com/oauth-redirect")
            cb_qs = parse_qs(urlparse(cb_loc).query)
            assert cb_qs["state"][0] == "xyz_state_123"
            auth_code = cb_qs["code"][0]

            # 10. Wrong PKCE verifier fails token exchange
            bad_tok = await client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": "https://vertexaisearch.cloud.google.com/oauth-redirect",
                    "client_id": client_id,
                    "code_verifier": "wrong_verifier_000000000000000000000000000000000000000000",
                },
            )
            assert bad_tok.status_code == 400

            # 11. Valid PKCE verifier exchanges for Bearer token
            tok_resp = await client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": "https://vertexaisearch.cloud.google.com/oauth-redirect",
                    "client_id": client_id,
                    "code_verifier": verifier,
                },
            )
            assert tok_resp.status_code == 200
            tok_data = tok_resp.json()
            access_token = tok_data["access_token"]
            assert tok_data["token_type"].lower() == "bearer"

            # 12. Authenticated MCP initialize + tools/list + tools/call
            mcp_headers = {
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json, text/event-stream",
            }
            init_resp = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest-gemini", "version": "1.0"},
                    },
                },
            )
            assert init_resp.status_code == 200
            session_id = init_resp.headers.get("mcp-session-id")
            if session_id:
                mcp_headers["mcp-session-id"] = session_id

            await client.post(
                "/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )

            call_resp = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "demo.txt", "start_line": 1, "end_line": 10},
                    },
                },
            )
            assert call_resp.status_code == 200
            body_text = call_resp.text
            assert re.search(r"1:\s*hello oauth", body_text)

            # 13. Stateless mode: even a stale/unknown mcp-session-id must succeed (no 404)
            stale_headers = {**mcp_headers, "mcp-session-id": "stale-session-after-restart"}
            stale_resp = await client.post(
                "/mcp",
                headers=stale_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "demo.txt", "start_line": 1, "end_line": 10},
                    },
                },
            )
            assert stale_resp.status_code == 200
            assert re.search(r"1:\s*hello oauth", stale_resp.text)


@pytest.mark.asyncio
async def test_google_style_basic_auth_token_exchange(oauth_app) -> None:
    """Google DCR omits token_endpoint_auth_method and sends Basic Auth on POST /token."""
    app, public_url = oauth_app
    tunnel_headers = {"Host": "demo-test.trycloudflare.com"}

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url=public_url,
            headers=tunnel_headers,
            follow_redirects=False,
        ) as client:
            reg = await client.post(
                "/register",
                json={
                    "client_name": "Google",
                    "redirect_uris": [
                        "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test"
                    ],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "application_type": "native",
                },
            )
            assert reg.status_code == 201
            reg_json = reg.json()
            client_id = reg_json["client_id"]
            client_secret = reg_json["client_secret"]
            assert client_secret

            verifier, challenge = _pkce_pair()
            redirect_uri = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test"
            auth_resp = await client.get(
                "/authorize",
                params={
                    "client_id": client_id,
                    "response_type": "code",
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "g_state_1",
                },
            )
            assert auth_resp.status_code == 302
            req_id = parse_qs(urlparse(auth_resp.headers["location"]).query)["req"][0]

            approve_resp = await client.post(
                "/local-approve",
                data={
                    "req": req_id,
                    "passphrase": "correct-horse-battery-staple",
                    "decision": "approve",
                },
            )
            assert approve_resp.status_code == 302
            auth_code = parse_qs(urlparse(approve_resp.headers["location"]).query)["code"][0]

            basic_b64 = base64.b64encode(
                f"{client_id}:{client_secret}".encode("utf-8")
            ).decode("ascii")
            # Intentionally omit client_id and client_secret from form body!
            tok_resp = await client.post(
                "/token",
                headers={"Authorization": f"Basic {basic_b64}"},
                data={
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
            assert tok_resp.status_code == 200
            tok_data = tok_resp.json()
            assert tok_data["access_token"]
            assert tok_data["refresh_token"]

            mcp_headers = {
                "Authorization": f"Bearer {tok_data['access_token']}",
                "Accept": "application/json, text/event-stream",
            }
            init_resp = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "google-mcp", "version": "1.0"},
                    },
                },
            )
            assert init_resp.status_code == 200

            # Concurrent/repeated refresh using the SAME refresh_token must both succeed
            refresh_tok = tok_data["refresh_token"]
            ref1 = await client.post(
                "/token",
                headers={"Authorization": f"Basic {basic_b64}"},
                data={"grant_type": "refresh_token", "refresh_token": refresh_tok},
            )
            ref2 = await client.post(
                "/token",
                headers={"Authorization": f"Basic {basic_b64}"},
                data={"grant_type": "refresh_token", "refresh_token": refresh_tok},
            )
            assert ref1.status_code == 200
            assert ref2.status_code == 200
            new_at = ref2.json()["access_token"]
            assert new_at

            init_resp2 = await client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {new_at}",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "google-mcp", "version": "1.0"},
                    },
                },
            )
            assert init_resp2.status_code == 200
