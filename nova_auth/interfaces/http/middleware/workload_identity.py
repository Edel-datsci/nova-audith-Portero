from __future__ import annotations

from fastapi import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from nova_auth.adapters.security.workload_identity import (
    WorkloadIdentityConfig,
    verify_workload_identity_headers,
)
from nova_auth.interfaces.http.middleware.service_identity import _requires_identity


class WorkloadIdentityMiddleware:
    """Workload identity gate for mutating routes behind trusted ingress/mesh."""

    def __init__(self, app: ASGIApp, config: WorkloadIdentityConfig) -> None:
        self.app = app
        self.config = config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope, receive=receive)
        if not _requires_identity(request):
            await self.app(scope, receive, send)
            return
        verification = verify_workload_identity_headers(
            config=self.config,
            headers=request.headers,
        )
        if not verification.accepted:
            response = JSONResponse(
                status_code=401,
                content={
                    "detail": "workload_identity_required",
                    "reasons": list(verification.reasons),
                },
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)
