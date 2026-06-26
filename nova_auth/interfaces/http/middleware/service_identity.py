from __future__ import annotations

from typing import Any

from fastapi import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from nova_auth.adapters.security.service_identity import (
    HEADER_SERVICE_ID,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    ServiceIdentityConfig,
    verify_service_identity,
)


EXEMPT_PREFIXES = (
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/release-candidate",
    "/reports",
)
PROTECTED_PREFIXES = (
    "/authorize",
    "/execute",
    "/agent-tools/call",
    "/warrants/issue",
    "/warrants/",
    "/modes/",
    "/hardening/",
    "/evidence/claims",
    "/actions/classify",
    "/actions/register_type",
    "/ledger/corrections",
    "/ledger/replay/",
    "/ledger/manual-overrides",
)


class ServiceIdentityMiddleware:
    """Pure-ASGI service identity gate for mutating control-plane routes."""

    def __init__(self, app: ASGIApp, config: ServiceIdentityConfig) -> None:
        self.app = app
        self.config = config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope, receive=receive)
        if not self.config.enabled or not _requires_identity(request):
            await self.app(scope, receive, send)
            return
        verification = verify_service_identity(
            config=self.config,
            service_id=request.headers.get(HEADER_SERVICE_ID),
            timestamp_raw=request.headers.get(HEADER_TIMESTAMP),
            signature=request.headers.get(HEADER_SIGNATURE),
            method=request.method,
            path=request.url.path,
        )
        if not verification.accepted:
            response = JSONResponse(
                status_code=401,
                content={
                    "detail": "service_identity_required",
                    "reasons": list(verification.reasons),
                },
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _requires_identity(request: Request) -> bool:
    if request.method.upper() not in {"POST", "PUT", "PATCH", "DELETE"}:
        return False
    path = request.url.path
    if path == "/":
        return False
    if any(path.startswith(prefix) for prefix in EXEMPT_PREFIXES):
        return False
    return any(path.startswith(prefix) for prefix in PROTECTED_PREFIXES)
