from __future__ import annotations

from fastapi import APIRouter

from nova_auth.application.release_candidate_service import ReleaseCandidateService
from nova_auth.domain.models import ReleaseCandidateReport, ReleaseEvidencePackage


def build_release_router(service: ReleaseCandidateService) -> APIRouter:
    router = APIRouter(prefix="/release-candidate", tags=["release-candidate"])

    @router.post("/audit", response_model=ReleaseCandidateReport)
    def audit_release_candidate() -> ReleaseCandidateReport:
        return service.audit()

    @router.get("/evidence-package", response_model=ReleaseEvidencePackage)
    def evidence_package() -> ReleaseEvidencePackage:
        return service.evidence_package()

    return router
