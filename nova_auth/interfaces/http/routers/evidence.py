from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, status

from nova_auth.application.evidence_service import ClaimConflictError, EvidenceIngestionService
from nova_auth.application.tier_classifier_service import ClaimNotFoundError, TierClassifierService
from nova_auth.domain.services import TierClassificationPolicyError
from nova_auth.application.ports import LedgerPort
from nova_auth.domain.models import EvidenceClaim, EvidenceRegistryRecord, TierClassificationRequest, TierClassificationResult


def build_evidence_router(
    service: EvidenceIngestionService,
    ledger: LedgerPort,
    tier_classifier: TierClassifierService | None = None,
) -> APIRouter:
    router = APIRouter(tags=["evidence"])

    @router.post(
        "/evidence/claims",
        response_model=EvidenceRegistryRecord,
        status_code=status.HTTP_201_CREATED,
    )
    def create_claim(claim: EvidenceClaim) -> EvidenceRegistryRecord:
        try:
            outcome = service.submit_claim(claim)
        except ClaimConflictError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="claim_id_replay_payload_mismatch",
            ) from exc
        return outcome.record

    @router.get("/evidence/claims/{claim_id}", response_model=EvidenceRegistryRecord)
    def get_claim(claim_id: str) -> EvidenceRegistryRecord:
        record = service.get_claim(claim_id)
        if record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="claim_not_found")
        return record

    @router.get("/evidence/claims", response_model=list[EvidenceRegistryRecord])
    def list_claims() -> list[EvidenceRegistryRecord]:
        return service.list_claims()


    @router.post("/evidence/claims/{claim_id}/classify", response_model=TierClassificationResult)
    def classify_claim(
        claim_id: str,
        request: TierClassificationRequest | None = Body(default=None),
    ) -> TierClassificationResult:
        classifier = tier_classifier or TierClassifierService(registry=service.registry, ledger=ledger)
        try:
            return classifier.classify(claim_id, request=request)
        except ClaimNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="claim_not_found") from exc
        except TierClassificationPolicyError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return router
