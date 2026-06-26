from __future__ import annotations

from fastapi import APIRouter

from nova_auth.application.authorization_service import AuthorizationService
from nova_auth.domain.models import AuthorizationDecision, AuthorizationRequest


def build_authorization_router(service: AuthorizationService) -> APIRouter:
    router = APIRouter(tags=["authorization"])

    @router.post("/authorize", response_model=AuthorizationDecision)
    def authorize(payload: AuthorizationRequest) -> AuthorizationDecision:
        return service.authorize(payload)

    return router
