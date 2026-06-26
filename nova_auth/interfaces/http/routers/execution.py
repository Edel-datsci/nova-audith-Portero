from __future__ import annotations

from fastapi import APIRouter

from nova_auth.domain.models import ExecutionRequest, ExecutionResult
from nova_auth.interfaces.sdk.pep import PepClient


def build_execution_router(pep: PepClient) -> APIRouter:
    router = APIRouter(tags=["execution"])

    @router.post("/execute/mock", response_model=ExecutionResult)
    def execute_mock(payload: ExecutionRequest) -> ExecutionResult:
        return pep.execute_with_authorization(
            payload.action,
            warrant=payload.warrant,
            context=payload.context,
            lease_seconds=payload.lease_seconds,
            dry_run=payload.dry_run,
        )

    return router
