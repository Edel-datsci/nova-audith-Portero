from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, status

from nova_auth.application.hardening_service import HardeningError, HardeningService
from nova_auth.domain.models import (
    BackupRestoreResult,
    BackupSnapshot,
    ChaosScenarioRequest,
    ChaosScenarioResult,
    KeyRotationRequest,
    KeyRotationResult,
    PerformanceBenchmarkRequest,
    PerformanceBenchmarkResult,
    PolicyReviewRequest,
    PolicyReviewResult,
    ProductionReadinessReport,
    SecurityAssessmentResult,
)


def build_hardening_router(service: HardeningService) -> APIRouter:
    router = APIRouter(prefix="/hardening", tags=["hardening"])

    @router.post("/keys/rotate", response_model=KeyRotationResult)
    def rotate_key(payload: KeyRotationRequest) -> KeyRotationResult:
        try:
            return service.rotate_signing_key(payload)
        except HardeningError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @router.post("/backup", response_model=BackupSnapshot, status_code=status.HTTP_201_CREATED)
    def create_backup() -> BackupSnapshot:
        return service.create_backup()

    @router.post("/backup/restore", response_model=BackupRestoreResult)
    def restore_backup(payload: BackupSnapshot) -> BackupRestoreResult:
        return service.restore_backup(payload)

    @router.post("/performance/benchmark", response_model=PerformanceBenchmarkResult)
    def benchmark_authorization(
        payload: PerformanceBenchmarkRequest | None = Body(default=None),
    ) -> PerformanceBenchmarkResult:
        return service.benchmark_authorization(payload)

    @router.post("/chaos/run", response_model=ChaosScenarioResult)
    def run_chaos(payload: ChaosScenarioRequest) -> ChaosScenarioResult:
        return service.run_chaos_scenario(payload)

    @router.post("/security/assess", response_model=SecurityAssessmentResult)
    def assess_security() -> SecurityAssessmentResult:
        return service.run_security_assessment()

    @router.post("/policy-reviews", response_model=PolicyReviewResult)
    def record_policy_review(payload: PolicyReviewRequest) -> PolicyReviewResult:
        return service.record_policy_review(payload)

    @router.get("/readiness", response_model=ProductionReadinessReport)
    def readiness() -> ProductionReadinessReport:
        return service.production_readiness_report()

    return router
