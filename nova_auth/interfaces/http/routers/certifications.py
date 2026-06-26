from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from nova_auth.application.certification_service import CertificationError, CertificationService
from nova_auth.domain.models import ExperimentCertificationRequest, ExperimentCertificationResult


def build_certifications_router(service: CertificationService) -> APIRouter:
    router = APIRouter(tags=["certifications"])

    @router.post("/evidence/claims/{claim_id}/certify", response_model=ExperimentCertificationResult)
    def certify_claim(claim_id: str, payload: ExperimentCertificationRequest) -> ExperimentCertificationResult:
        if payload.claim_id != claim_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="claim_id_path_body_mismatch")
        try:
            return service.certify(payload)
        except CertificationError as exc:
            code = status.HTTP_404_NOT_FOUND if "not_found" in str(exc) else status.HTTP_400_BAD_REQUEST
            raise HTTPException(status_code=code, detail=str(exc)) from exc

    return router
