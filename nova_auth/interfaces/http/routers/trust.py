from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from nova_auth.application.evidence_trust_service import EvidenceTrustError, EvidenceTrustService, WarrantDriftError
from nova_auth.domain.models import EvidenceTrustAssessment, WarrantDriftAssessment


def build_trust_router(service: EvidenceTrustService) -> APIRouter:
    router = APIRouter(tags=["trust"])

    @router.post("/evidence/claims/{claim_id}/trust/assess", response_model=EvidenceTrustAssessment)
    def assess_claim_trust(claim_id: str) -> EvidenceTrustAssessment:
        try:
            return service.assess_claim(claim_id)
        except EvidenceTrustError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @router.post("/warrants/{warrant_id}/drift/assess", response_model=WarrantDriftAssessment)
    def assess_warrant_drift(warrant_id: str) -> WarrantDriftAssessment:
        try:
            return service.assess_warrant_drift(warrant_id)
        except WarrantDriftError as exc:
            code = status.HTTP_404_NOT_FOUND if "not_found" in str(exc) else status.HTTP_400_BAD_REQUEST
            raise HTTPException(status_code=code, detail=str(exc)) from exc

    return router
