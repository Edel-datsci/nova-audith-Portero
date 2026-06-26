from __future__ import annotations

from fastapi import APIRouter

from nova_auth.application.pilot_service import PilotEndToEndService
from nova_auth.domain.models import PilotRunResult


def build_pilot_router(service: PilotEndToEndService) -> APIRouter:
    router = APIRouter(tags=["pilot"])

    @router.post("/pilot/e2e/run", response_model=PilotRunResult)
    def run_pilot_e2e() -> PilotRunResult:
        return service.run()

    return router
