"""Self-hosted OAuth 2.1 + Dynamic Client Registration provider for Gemini Web/App."""

from __future__ import annotations

import base64
import hmac
import html
import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from security import BASE_DIR, SecurityManager


def load_or_create_passphrase(env_file: Path | None = None) -> str:
    """Load MCP_AUTH_PASSPHRASE from env or .env.local, or generate and persist one."""
    env_val = os.environ.get("MCP_AUTH_PASSPHRASE", "").strip()
    if env_val:
        return env_val

    target_env = env_file or (BASE_DIR / ".env.local")
    if target_env.exists():
        for raw_line in target_env.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "MCP_AUTH_PASSPHRASE":
                val = v.strip().strip('"').strip("'")
                if val:
                    return val

    generated = secrets.token_urlsafe(18)
    target_env.parent.mkdir(parents=True, exist_ok=True)
    existing = target_env.read_text(encoding="utf-8") if target_env.exists() else ""
    prefix = "" if (not existing or existing.endswith("\n")) else "\n"
    target_env.write_text(
        f"{existing}{prefix}MCP_AUTH_PASSPHRASE={generated}\n",
        encoding="utf-8",
    )
    return generated


@dataclass
class PendingAuthRequest:
    """Pending user-consent request waiting on /local-approve."""

    req_id: str
    client_id: str
    client_name: str
    params: AuthorizationParams
    created_at: float
    expires_at: float
    failed_attempts: int = 0


class LocalOAuthProvider(
    OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]
):
    """OAuth 2.1 Authorization Server provider with DCR and local passphrase approval."""

    def __init__(
        self,
        *,
        public_url: str,
        passphrase: str,
        security: SecurityManager,
        state_file: Path | None = None,
    ) -> None:
        self.public_url = public_url.rstrip("/")
        self.passphrase = passphrase
        self.security = security
        self.state_file = state_file or (BASE_DIR / "logs" / "oauth_state.json")

        self.clients: dict[str, OAuthClientInformationFull] = {}
        self.pending_requests: dict[str, PendingAuthRequest] = {}
        self.auth_codes: dict[str, AuthorizationCode] = {}
        self.access_tokens: dict[str, AccessToken] = {}
        self.refresh_tokens: dict[str, RefreshToken] = {}

        self._load_state()

    def _load_state(self) -> None:
        if not self.state_file.exists():
            return
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
        except Exception:
            return
        now = time.time()
        for cid, cdata in raw.get("clients", {}).items():
            try:
                self.clients[cid] = OAuthClientInformationFull.model_validate(cdata)
            except Exception:
                continue
        for tok, tdata in raw.get("access_tokens", {}).items():
            try:
                at = AccessToken.model_validate(tdata)
                if at.expires_at is None or at.expires_at > now:
                    self.access_tokens[tok] = at
            except Exception:
                continue
        for rtok, rdata in raw.get("refresh_tokens", {}).items():
            try:
                rt = RefreshToken.model_validate(rdata)
                if rt.expires_at is None or rt.expires_at > now:
                    self.refresh_tokens[rtok] = rt
            except Exception:
                continue

    def _save_state(self) -> None:
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "clients": {
                    cid: client.model_dump(mode="json")
                    for cid, client in self.clients.items()
                },
                "access_tokens": {
                    tok: at.model_dump(mode="json")
                    for tok, at in self.access_tokens.items()
                },
                "refresh_tokens": {
                    rtok: rt.model_dump(mode="json")
                    for rtok, rt in self.refresh_tokens.items()
                },
            }
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.state_file)
        except Exception:
            # Never crash auth flow on optional state persistence error
            pass

    def _is_host_allowed(self, host: str) -> bool:
        if host in self.security.allowed_redirect_hosts:
            return True
        return any(
            pat.startswith("*.") and host.endswith(pat[1:])
            for pat in self.security.allowed_redirect_hosts
        )

    def _validate_redirect_uri(self, uri_str: str) -> None:
        parsed = urlparse(uri_str)
        host = (parsed.hostname or "").lower()
        scheme = (parsed.scheme or "").lower()
        if not host:
            self.security.audit(
                "oauth_register_rejected",
                {"redirect_uri": uri_str, "host": host},
                "rejected:missing_host",
                0,
            )
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description=f"Missing hostname in redirect_uri: {uri_str}",
            )
        if not self._is_host_allowed(host):
            self.security.audit(
                "oauth_register_rejected",
                {"redirect_uri": uri_str, "host": host},
                "rejected:disallowed_host",
                0,
            )
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description=(
                    f"Redirect host '{host}' is not in allowed_redirect_hosts."
                ),
            )
        is_local = host in {"localhost", "127.0.0.1"}
        if scheme != "https" and not (is_local and scheme == "http"):
            self.security.audit(
                "oauth_register_rejected",
                {"redirect_uri": uri_str, "host": host},
                "rejected:invalid_scheme",
                0,
            )
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description=(
                    f"Redirect URI must use https (http allowed only for localhost): {uri_str}"
                ),
            )

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self.clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not client_info.redirect_uris:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="At least one redirect_uri is required.",
            )
        for uri in client_info.redirect_uris:
            self._validate_redirect_uri(str(uri))

        if not client_info.client_id:
            client_info.client_id = f"mcp_{secrets.token_urlsafe(16)}"
        self.clients[client_info.client_id] = client_info
        max_clients = 50
        while len(self.clients) > max_clients:
            oldest_cid = min(
                (cid for cid in self.clients if cid != client_info.client_id),
                key=lambda cid: self.clients[cid].client_id_issued_at or 0,
            )
            self.clients.pop(oldest_cid, None)
        self._save_state()
        self.security.audit(
            "oauth_register",
            {
                "client_name": client_info.client_name,
                "redirect_uris": [str(u) for u in client_info.redirect_uris],
            },
            "ok",
            0,
        )

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        self._cleanup_expired()
        self._validate_redirect_uri(str(params.redirect_uri))

        req_id = secrets.token_urlsafe(24)
        now = time.time()
        self.pending_requests[req_id] = PendingAuthRequest(
            req_id=req_id,
            client_id=client.client_id,
            client_name=client.client_name or client.client_id,
            params=params,
            created_at=now,
            expires_at=now + self.security.auth_code_ttl_sec,
        )
        return f"{self.public_url}/local-approve?req={req_id}"

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        code_obj = self.auth_codes.get(authorization_code)
        if code_obj is None or code_obj.client_id != client.client_id:
            return None
        if code_obj.expires_at < time.time():
            self.auth_codes.pop(authorization_code, None)
            return None
        return code_obj

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        # Single-use authorization code
        self.auth_codes.pop(authorization_code.code, None)
        return self._issue_tokens(
            client_id=client.client_id,
            scopes=authorization_code.scopes,
            resource=authorization_code.resource,
            subject=authorization_code.subject or "local-owner",
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        rt = self.refresh_tokens.get(refresh_token)
        if rt is None or rt.client_id != client.client_id:
            return None
        if rt.expires_at is not None and rt.expires_at < time.time():
            self.refresh_tokens.pop(refresh_token, None)
            self._save_state()
            return None
        return rt

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        # Keep the same refresh token (sliding TTL) so concurrent Google refreshes never race
        effective_scopes = scopes or refresh_token.scopes
        return self._issue_tokens(
            client_id=client.client_id,
            scopes=effective_scopes,
            resource=refresh_token.resource,
            subject=refresh_token.subject or "local-owner",
            existing_refresh_token=refresh_token,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        at = self.access_tokens.get(token)
        if at is None:
            return None
        if at.expires_at is not None and at.expires_at < time.time():
            self.access_tokens.pop(token, None)
            self._save_state()
            return None
        return at

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if isinstance(token, AccessToken):
            self.access_tokens.pop(token.token, None)
        elif isinstance(token, RefreshToken):
            self.refresh_tokens.pop(token.token, None)
        self._save_state()

    def _issue_tokens(
        self,
        *,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        subject: str,
        existing_refresh_token: RefreshToken | None = None,
    ) -> OAuthToken:
        now = int(time.time())
        # Prune expired tokens to keep oauth_state.json compact
        for tok in [
            k for k, v in self.access_tokens.items() if v.expires_at is not None and v.expires_at < now
        ]:
            self.access_tokens.pop(tok, None)
        for rtok in [
            k for k, v in self.refresh_tokens.items() if v.expires_at is not None and v.expires_at < now
        ]:
            self.refresh_tokens.pop(rtok, None)

        access_str = f"mcp_at_{secrets.token_urlsafe(32)}"
        access_obj = AccessToken(
            token=access_str,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + self.security.access_token_ttl_sec,
            resource=resource,
            subject=subject,
        )
        self.access_tokens[access_str] = access_obj

        if existing_refresh_token is not None:
            refresh_str = existing_refresh_token.token
            existing_refresh_token.expires_at = now + self.security.refresh_token_ttl_sec
            self.refresh_tokens[refresh_str] = existing_refresh_token
        else:
            refresh_str = f"mcp_rt_{secrets.token_urlsafe(32)}"
            refresh_obj = RefreshToken(
                token=refresh_str,
                client_id=client_id,
                scopes=scopes,
                expires_at=now + self.security.refresh_token_ttl_sec,
                resource=resource,
                subject=subject,
            )
            self.refresh_tokens[refresh_str] = refresh_obj

        self._save_state()

        return OAuthToken(
            access_token=access_str,
            token_type="Bearer",
            expires_in=self.security.access_token_ttl_sec,
            refresh_token=refresh_str,
            scope=" ".join(scopes) if scopes else None,
        )

    def _cleanup_expired(self) -> None:
        now = time.time()
        expired_reqs = [k for k, v in self.pending_requests.items() if v.expires_at < now]
        for k in expired_reqs:
            self.pending_requests.pop(k, None)
        expired_codes = [k for k, v in self.auth_codes.items() if v.expires_at < now]
        for k in expired_codes:
            self.auth_codes.pop(k, None)

    def _render_approval_html(
        self, pending: PendingAuthRequest, *, error_msg: str | None = None
    ) -> str:
        scopes_str = ", ".join(pending.params.scopes or ["mcp:tools"])
        err_block = (
            f'<div class="error">{html.escape(error_msg)}</div>' if error_msg else ""
        )
        return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Local PC MCP Authorization</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 28px; width: 420px; max-width: 92vw; box-shadow: 0 20px 50px rgba(0,0,0,0.45); }}
    h1 {{ font-size: 20px; margin: 0 0 8px; color: #f8fafc; }}
    p.sub {{ font-size: 13px; color: #94a3b8; margin: 0 0 18px; }}
    .meta {{ background: #0f172a; border-radius: 8px; padding: 12px; font-size: 13px; margin-bottom: 18px; word-break: break-all; }}
    .meta div {{ margin-bottom: 6px; }}
    .meta div:last-child {{ margin-bottom: 0; }}
    .label {{ color: #94a3b8; }}
    input[type="password"] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 14px; margin-bottom: 14px; }}
    .actions {{ display: flex; gap: 10px; }}
    button {{ flex: 1; padding: 10px 14px; border-radius: 8px; border: none; font-size: 14px; font-weight: 600; cursor: pointer; }}
    .approve {{ background: #2563eb; color: #fff; }}
    .deny {{ background: #334155; color: #e2e8f0; }}
    .error {{ background: #7f1d1d; color: #fecaca; border: 1px solid #ef4444; padding: 10px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Local PC MCP 访问授权 / Authorization</h1>
    <p class="sub">外部客户端正在请求访问你本机沙箱工作区（L1 + L2）。</p>
    {err_block}
    <div class="meta">
      <div><span class="label">客户端 / Client：</span>{html.escape(pending.client_name)}</div>
      <div><span class="label">回调地址 / Redirect：</span>{html.escape(str(pending.params.redirect_uri))}</div>
      <div><span class="label">申请权限 / Scopes：</span>{html.escape(scopes_str)}</div>
    </div>
    <form method="post" action="/local-approve">
      <input type="hidden" name="req" value="{html.escape(pending.req_id)}" />
      <label class="label" style="display:block;font-size:13px;margin-bottom:6px;">本地授权口令（MCP_AUTH_PASSPHRASE）</label>
      <input type="password" name="passphrase" placeholder="粘贴终端显示的授权口令 / Paste passphrase" autocomplete="off" autofocus />
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny">拒绝 / Deny</button>
        <button class="approve" type="submit" name="decision" value="approve">批准授权 / Approve</button>
      </div>
    </form>
  </div>
</body>
</html>"""

    async def handle_approval_route(self, request: Request) -> Response:
        """Handle GET/POST /local-approve consent page."""
        self._cleanup_expired()
        if request.method == "GET":
            req_id = request.query_params.get("req", "")
            pending = self.pending_requests.get(req_id)
            if pending is None:
                return HTMLResponse(
                    "<h3>授权请求不存在或已过期，请在 Gemini 中重新发起连接。</h3>",
                    status_code=400,
                )
            return HTMLResponse(self._render_approval_html(pending))

        form = await request.form()
        req_id = str(form.get("req", ""))
        decision = str(form.get("decision", "approve"))
        submitted = str(form.get("passphrase", "")).strip()

        pending = self.pending_requests.get(req_id)
        if pending is None:
            return HTMLResponse(
                "<h3>授权请求不存在或已过期，请在 Gemini 中重新发起连接。</h3>",
                status_code=400,
            )

        if decision == "deny":
            self.pending_requests.pop(req_id, None)
            deny_url = construct_redirect_uri(
                str(pending.params.redirect_uri),
                error="access_denied",
                state=pending.params.state,
            )
            return RedirectResponse(url=deny_url, status_code=302)

        if not hmac.compare_digest(submitted, self.passphrase):
            pending.failed_attempts += 1
            if pending.failed_attempts >= 5:
                self.pending_requests.pop(req_id, None)
                err_url = construct_redirect_uri(
                    str(pending.params.redirect_uri),
                    error="access_denied",
                    state=pending.params.state,
                )
                return RedirectResponse(url=err_url, status_code=302)
            return HTMLResponse(
                self._render_approval_html(
                    pending,
                    error_msg=f"口令不正确（剩余 {5 - pending.failed_attempts} 次尝试机会）。",
                ),
                status_code=403,
            )

        self.pending_requests.pop(req_id, None)
        code_str = secrets.token_urlsafe(32)
        scopes = list(pending.params.scopes or [])
        auth_code = AuthorizationCode(
            code=code_str,
            scopes=scopes,
            expires_at=time.time() + self.security.auth_code_ttl_sec,
            client_id=pending.client_id,
            code_challenge=pending.params.code_challenge,
            redirect_uri=pending.params.redirect_uri,
            redirect_uri_provided_explicitly=pending.params.redirect_uri_provided_explicitly,
            resource=pending.params.resource,
            subject="local-owner",
        )
        self.auth_codes[code_str] = auth_code
        self.security.audit("oauth_approve", {"client_id": pending.client_id}, "ok", 0)

        redirect_url = construct_redirect_uri(
            str(pending.params.redirect_uri),
            code=code_str,
            state=pending.params.state,
        )
        return RedirectResponse(url=redirect_url, status_code=302)


class OAuthTokenCompatMiddleware:
    """ASGI middleware injecting RFC 6749 Basic Auth credentials into /token form bodies."""

    def __init__(self, app: Any, security: SecurityManager) -> None:
        self.app = app
        self.security = security

    @staticmethod
    def _extract_basic_credentials(headers: dict[bytes, bytes]) -> tuple[str, str] | None:
        raw_auth = headers.get(b"authorization", b"").decode("latin-1").strip()
        if not raw_auth.lower().startswith("basic "):
            return None
        try:
            decoded = base64.b64decode(raw_auth[6:].strip()).decode("utf-8")
        except Exception:
            return None
        if ":" not in decoded:
            return None
        raw_cid, raw_secret = decoded.split(":", 1)
        return unquote(raw_cid), unquote(raw_secret)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if (
            scope.get("type") != "http"
            or scope.get("method") != "POST"
            or scope.get("path") not in {"/token", "/revoke"}
        ):
            await self.app(scope, receive, send)
            return

        t0 = time.monotonic()
        chunks: list[bytes] = []
        while True:
            message = await receive()
            if message["type"] == "http.request":
                body_part = message.get("body", b"")
                if body_part:
                    chunks.append(body_part)
                if not message.get("more_body", False):
                    break
            elif message["type"] == "http.disconnect":
                break

        raw_body = b"".join(chunks)
        header_list: list[tuple[bytes, bytes]] = list(scope.get("headers", []))
        headers_map = {k.lower(): v for k, v in header_list}
        content_type = headers_map.get(b"content-type", b"").decode("latin-1").lower()
        basic_creds = self._extract_basic_credentials(headers_map)

        effective_body = raw_body
        form_keys: list[str] = []
        is_form = not content_type or "application/x-www-form-urlencoded" in content_type

        if is_form:
            try:
                pairs = parse_qsl(raw_body.decode("utf-8"), keep_blank_values=True)
            except UnicodeDecodeError:
                pairs = []
            existing_keys = {k for k, _ in pairs}
            if basic_creds is not None:
                cid, csec = basic_creds
                if "client_id" not in existing_keys and cid:
                    pairs.append(("client_id", cid))
                    existing_keys.add("client_id")
                if "client_secret" not in existing_keys and csec:
                    pairs.append(("client_secret", csec))
                    existing_keys.add("client_secret")
                effective_body = urlencode(pairs).encode("utf-8")
                scope = dict(scope)
                new_headers = [
                    (k, v) for k, v in header_list if k.lower() != b"content-length"
                ]
                new_headers.append(
                    (b"content-length", str(len(effective_body)).encode("ascii"))
                )
                scope["headers"] = new_headers
            form_keys = sorted({k for k, _ in pairs})

        body_sent = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": effective_body, "more_body": False}
            return {"type": "http.disconnect"}

        response_status = 500
        err_chunks: list[bytes] = []

        async def capture_send(message: dict[str, Any]) -> None:
            nonlocal response_status
            if message["type"] == "http.response.start":
                response_status = int(message.get("status", 500))
            elif message["type"] == "http.response.body" and response_status >= 400:
                chunk = message.get("body", b"")
                if chunk and sum(len(c) for c in err_chunks) < 512:
                    err_chunks.append(chunk)
            await send(message)

        try:
            await self.app(scope, replay_receive, capture_send)
        finally:
            audit_args: dict[str, Any] = {
                "path": scope.get("path"),
                "form_keys": form_keys,
                "has_basic_auth": basic_creds is not None,
                "status": response_status,
            }
            if response_status >= 400 and err_chunks:
                err_text = b"".join(err_chunks).decode("utf-8", errors="replace")[:300]
                audit_args["error_body"] = err_text
            self.security.audit(
                "oauth_token",
                audit_args,
                "ok" if response_status < 400 else f"http:{response_status}",
                int((time.monotonic() - t0) * 1000),
            )
