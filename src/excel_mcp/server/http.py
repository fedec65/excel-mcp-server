"""Serving over Streamable HTTP, optionally behind a bearer token."""

import hmac
from pathlib import Path

import uvicorn
from mcp.server import MCPServer
from starlette.types import ASGIApp, Receive, Scope, Send

from excel_mcp.tenancy import current_tenant, parse_tenant_id


class BearerTokenMiddleware:
    """Reject HTTP requests that do not carry ``Authorization: Bearer <token>``."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        if not token:
            raise ValueError("Bearer token must be non-empty")
        self.app = app
        self.token = token.encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            header = dict(scope["headers"]).get(b"authorization", b"")
            scheme, _, credentials = header.partition(b" ")
            if scheme.lower() != b"bearer" or not hmac.compare_digest(credentials, self.token):
                await _unauthorized(send)
                return
        await self.app(scope, receive, send)


async def _unauthorized(send: Send) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": 401,
            "headers": [
                (b"content-type", b"application/json"),
                (b"www-authenticate", b"Bearer"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})


class TenantMiddleware:
    """Bind a request to its validated tenant directory."""

    def __init__(self, app: ASGIApp, allowed_dirs: list[Path]) -> None:
        self.app = app
        self.allowed_dirs = [directory.resolve() for directory in allowed_dirs]
        for index, directory in enumerate(self.allowed_dirs):
            for other in self.allowed_dirs[index + 1 :]:
                if directory.is_relative_to(other) or other.is_relative_to(directory):
                    raise ValueError("Multi-tenant base directories must not overlap")
        self.session_tenants: dict[str, str] = {}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope["headers"])
        tenant_id = parse_tenant_id(headers.get(b"x-bcc-tenant-id", b""))
        if tenant_id is None:
            await _bad_tenant_request(send)
            return

        session_id = headers.get(b"mcp-session-id", b"").decode("ascii", errors="ignore")
        bound_tenant = self.session_tenants.get(session_id)
        if bound_tenant is not None and bound_tenant != tenant_id:
            await _session_tenant_mismatch(send)
            return

        primary_root = self.allowed_dirs[0] / tenant_id
        primary_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if primary_root.is_symlink() or primary_root.resolve() != primary_root:
            await _tenant_root_error(send)
            return
        primary_root.chmod(0o700)
        for directory in self.allowed_dirs[1:]:
            root = directory / tenant_id
            if not root.exists() and not root.is_symlink():
                continue
            if root.is_symlink() or not root.is_dir() or root.resolve() != root:
                await _tenant_root_error(send)
                return

        token = current_tenant.set(tenant_id)

        async def send_with_session(message):
            if message["type"] == "http.response.start":
                response_headers = dict(message.get("headers", []))
                new_session = response_headers.get(b"mcp-session-id", b"").decode(
                    "ascii", errors="ignore"
                )
                if new_session:
                    self.session_tenants.setdefault(new_session, tenant_id)
            await send(message)

        try:
            await self.app(scope, receive, send_with_session)
        finally:
            if scope.get("method") == "DELETE" and session_id:
                self.session_tenants.pop(session_id, None)
            current_tenant.reset(token)


async def _bad_tenant_request(send: Send) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": 400,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": b'{"error":"invalid_tenant"}'})


async def _tenant_root_error(send: Send) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": 500,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": b'{"error":"invalid_tenant_root"}'})


# The hosts for which the MCP SDK enables DNS rebinding protection. Other
# loopback addresses such as 127.0.0.2 would be reachable through a rebound
# domain without it, so they need a token like any public address.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def is_loopback(host: str) -> bool:
    return host in LOOPBACK_HOSTS


def build_app(
    server: MCPServer, host: str, token: str | None, tenant_roots: list[Path] | None = None
) -> ASGIApp:
    app = server.streamable_http_app(host=host)
    if tenant_roots:
        app = TenantMiddleware(app, tenant_roots)
    return BearerTokenMiddleware(app, token) if token else app


def serve(
    server: MCPServer,
    host: str,
    port: int,
    token: str | None,
    tenant_roots: list[Path] | None = None,
) -> None:
    uvicorn.run(
        build_app(server, host, token, tenant_roots), host=host, port=port, log_level="warning"
    )


async def _session_tenant_mismatch(send: Send) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": 403,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": b'{"error":"session_tenant_mismatch"}'})
