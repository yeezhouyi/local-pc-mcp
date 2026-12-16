"""Local PC MCP server entry point supporting stdio and OAuth-protected Streamable HTTP."""

from __future__ import annotations

import argparse
from pathlib import Path
from urllib.parse import urlparse

from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from auth import LocalOAuthProvider, OAuthTokenCompatMiddleware, load_or_create_passphrase
from security import BASE_DIR, SecurityManager
from tools import register_exec_tools, register_fs_tools, register_sys_tools


def build_transport_security(
    *,
    host: str,
    port: int,
    public_url: str | None = None,
) -> TransportSecuritySettings:
    """Allow local loopbacks plus the exact public tunnel host/origin."""
    allowed_hosts = [
        "127.0.0.1",
        f"127.0.0.1:{port}",
        "127.0.0.1:*",
        "localhost",
        f"localhost:{port}",
        "localhost:*",
    ]
    allowed_origins = [
        "http://127.0.0.1",
        f"http://127.0.0.1:{port}",
        "http://127.0.0.1:*",
        "http://localhost",
        f"http://localhost:{port}",
        "http://localhost:*",
        "https://gemini.google.com",
        "https://vertexaisearch.cloud.google.com",
    ]
    if host not in {"127.0.0.1", "localhost", "0.0.0.0"}:
        allowed_hosts.extend([host, f"{host}:{port}", f"{host}:*"])
    if public_url:
        parsed = urlparse(public_url.rstrip("/"))
        if parsed.netloc:
            allowed_hosts.append(parsed.netloc)
            if parsed.hostname:
                allowed_hosts.extend([parsed.hostname, f"{parsed.hostname}:*"])
            if parsed.scheme:
                allowed_origins.append(f"{parsed.scheme}://{parsed.netloc}")

    # Deduplicate preserving order
    allowed_hosts = list(dict.fromkeys(allowed_hosts))
    allowed_origins = list(dict.fromkeys(allowed_origins))
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


def create_server(
    *,
    config_path: Path | str | None = None,
    transport: str = "stdio",
    host: str = "127.0.0.1",
    port: int = 8765,
    public_url: str | None = None,
    enable_auth: bool = True,
    passphrase: str | None = None,
    oauth_state_file: Path | None = None,
) -> tuple[MCPServer, SecurityManager, LocalOAuthProvider | None, TransportSecuritySettings]:
    """Create and wire the MCPServer, security manager, OAuth provider, and tools."""
    sec = SecurityManager(config_path=config_path)

    effective_public_url = (public_url or f"http://{host}:{port}").rstrip("/")
    oauth_provider: LocalOAuthProvider | None = None
    auth_settings: AuthSettings | None = None

    if transport == "streamable-http" and enable_auth:
        effective_passphrase = passphrase or load_or_create_passphrase()
        oauth_provider = LocalOAuthProvider(
            public_url=effective_public_url,
            passphrase=effective_passphrase,
            security=sec,
            state_file=oauth_state_file,
        )
        auth_settings = AuthSettings(
            issuer_url=effective_public_url,  # type: ignore[arg-type]
            resource_server_url=f"{effective_public_url}/mcp",  # type: ignore[arg-type]
            client_registration_options=ClientRegistrationOptions(
                enabled=True,
                valid_scopes=None,
                default_scopes=["mcp:tools"],
            ),
            revocation_options=RevocationOptions(enabled=True),
            required_scopes=None,
            validate_token_resource=False,
        )

    mcp = MCPServer(
        name="LocalPCControl",
        instructions=(
            "Controlled local Windows PC access (L1 read/system + L2 workspace write/exec/WSL). "
            "All paths are restricted to configured allowed_roots and sensitive paths are blocked. "
            "IMPORTANT: Remote MCP calls have a ~20s timeout; keep synchronous run_command/run_wsl_command "
            "calls fast (<15s), NEVER run blocking sleep commands synchronously, and ALWAYS use "
            "manage_background_task(action='start') for builds, training, or long tests."
        ),
        auth_server_provider=oauth_provider,
        auth=auth_settings,
    )

    register_fs_tools(mcp, sec)
    register_sys_tools(mcp, sec)
    register_exec_tools(mcp, sec)

    @mcp.custom_route("/health", methods=["GET"])
    async def health_check(_request: Request) -> Response:
        return JSONResponse(
            {
                "status": "ok",
                "kill_switch": sec.is_kill_switch_active(),
                "auth_enabled": oauth_provider is not None,
            }
        )

    if oauth_provider is not None:

        @mcp.custom_route("/local-approve", methods=["GET", "POST"])
        async def local_approve(request: Request) -> Response:
            return await oauth_provider.handle_approval_route(request)

        @mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET", "OPTIONS"])
        async def protected_resource_root(request: Request) -> Response:
            cors_headers = {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "GET, OPTIONS",
                "Access-Control-Allow-Headers": "*",
            }
            if request.method == "OPTIONS":
                return Response(status_code=204, headers=cors_headers)
            return JSONResponse(
                {
                    "resource": f"{effective_public_url}/mcp",
                    "authorization_servers": [effective_public_url],
                    "scopes_supported": ["mcp:tools"],
                    "bearer_methods_supported": ["header"],
                },
                headers=cors_headers,
            )

    transport_sec = build_transport_security(
        host=host, port=port, public_url=effective_public_url
    )
    return mcp, sec, oauth_provider, transport_sec


def build_http_app(
    mcp: MCPServer,
    sec: SecurityManager,
    transport_sec: TransportSecuritySettings,
    *,
    host: str = "127.0.0.1",
    json_response: bool = False,
    stateless_http: bool = True,
) -> Starlette:
    """Create the Streamable HTTP Starlette app with OAuth /token Basic-Auth compat."""
    starlette_app = mcp.streamable_http_app(
        transport_security=transport_sec,
        host=host,
        json_response=json_response,
        stateless_http=stateless_http,
    )
    starlette_app.add_middleware(OAuthTokenCompatMiddleware, security=sec)
    return starlette_app


def _is_loopback_url(url: str | None) -> bool:
    if not url:
        return True
    parsed = urlparse(url)
    return (parsed.hostname or "").lower() in {"127.0.0.1", "localhost"}


def main() -> None:
    parser = argparse.ArgumentParser(description="Local PC MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport mode",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for HTTP mode")
    parser.add_argument("--port", type=int, default=8765, help="Bind port for HTTP mode")
    parser.add_argument(
        "--public-url",
        default=None,
        help="Public HTTPS base URL (e.g. https://xxx.ts.net)",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to config.yaml (defaults to config.yaml, falling back to config.example.yaml)",
    )
    parser.add_argument(
        "--no-auth",
        action="store_true",
        help="Disable OAuth in HTTP mode (allowed only on localhost without public URL)",
    )
    args = parser.parse_args()

    if args.no_auth and (
        args.host not in {"127.0.0.1", "localhost"} or not _is_loopback_url(args.public_url)
    ):
        raise SystemExit(
            "Refusing to run with --no-auth on a non-loopback host or public URL."
        )

    mcp, sec, _oauth, transport_sec = create_server(
        config_path=args.config,
        transport=args.transport,
        host=args.host,
        port=args.port,
        public_url=args.public_url,
        enable_auth=not args.no_auth,
    )

    if args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        import uvicorn

        app = build_http_app(mcp, sec, transport_sec, host=args.host)
        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            log_level=mcp.settings.log_level.lower(),
        )


if __name__ == "__main__":
    main()
