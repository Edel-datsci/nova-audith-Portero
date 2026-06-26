from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, status

from nova_auth.application.warrant_service import WarrantIssueError, WarrantIssuerService, WarrantNotFoundError
from nova_auth.domain.models import WarrantIssueRequest, WarrantRevocationRequest, WarrantToken, WarrantVerificationResult


def build_warrant_router(service: WarrantIssuerService) -> APIRouter:
    router = APIRouter(tags=["warrants"])

    @router.post("/warrants/issue", response_model=WarrantToken, status_code=status.HTTP_201_CREATED)
    def issue_warrant(request: WarrantIssueRequest) -> WarrantToken:
        try:
            return service.issue(request)
        except WarrantIssueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @router.get("/warrants/{warrant_id}", response_model=WarrantToken)
    def get_warrant(warrant_id: str) -> WarrantToken:
        warrant = service.get(warrant_id)
        if warrant is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="warrant_not_found")
        return warrant

    @router.get("/warrants", response_model=list[WarrantToken])
    def list_warrants() -> list[WarrantToken]:
        return service.list()

    @router.post("/warrants/{warrant_id}/verify", response_model=WarrantVerificationResult)
    def verify_warrant(
        warrant_id: str,
        warrant: WarrantToken | None = Body(default=None),
    ) -> WarrantVerificationResult:
        try:
            if warrant is not None:
                if warrant.warrant_id != warrant_id:
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="warrant_id_mismatch")
                return service.verify(warrant)
            return service.verify_by_id(warrant_id)
        except WarrantNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="warrant_not_found") from exc

    @router.post("/warrants/{warrant_id}/revoke", response_model=WarrantVerificationResult)
    def revoke_warrant(warrant_id: str, request: WarrantRevocationRequest) -> WarrantVerificationResult:
        try:
            return service.revoke(warrant_id, request)
        except WarrantNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="warrant_not_found") from exc

    return router
