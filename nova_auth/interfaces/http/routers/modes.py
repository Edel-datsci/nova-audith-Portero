from __future__ import annotations

from fastapi import APIRouter, HTTPException

from nova_auth.application.mode_service import DomainModeError, DomainModeService
from nova_auth.domain.models import DomainModeChangeRequest, DomainModeConfig


def build_modes_router(mode_service: DomainModeService) -> APIRouter:
    router = APIRouter(prefix="/modes", tags=["enforcement-modes"])

    @router.get("/domains", response_model=list[DomainModeConfig])
    def list_domain_modes() -> list[DomainModeConfig]:
        return mode_service.list()

    @router.get("/domains/{domain}", response_model=DomainModeConfig | None)
    def get_domain_mode(domain: str) -> DomainModeConfig | None:
        return mode_service.get(domain)

    @router.post("/domains/{domain}", response_model=DomainModeConfig)
    def set_domain_mode(domain: str, payload: DomainModeChangeRequest) -> DomainModeConfig:
        try:
            return mode_service.set_mode(domain, payload)
        except DomainModeError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    return router
