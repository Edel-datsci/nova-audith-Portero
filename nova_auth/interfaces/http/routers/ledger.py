from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, status

from nova_auth.application.ledger_service import LedgerError, LedgerService
from nova_auth.domain.models import (
    AuditEvent,
    AuthorizationReplayRequest,
    AuthorizationReplayResult,
    LedgerCorrectionRequest,
    LedgerExport,
    LedgerIntegrityReport,
    LedgerRecord,
    ManualOverrideRequest,
    ManualOverrideResult,
)


def build_ledger_router(service: LedgerService) -> APIRouter:
    router = APIRouter(prefix="/ledger", tags=["ledger"])

    @router.get("/events", response_model=list[AuditEvent])
    def list_events() -> list[AuditEvent]:
        return service.list_events()

    @router.get("/records", response_model=list[LedgerRecord])
    def list_records() -> list[LedgerRecord]:
        return service.records()

    @router.get("/export", response_model=LedgerExport)
    def export_ledger() -> LedgerExport:
        return service.export()

    @router.get("/verify", response_model=LedgerIntegrityReport)
    def verify_ledger() -> LedgerIntegrityReport:
        return service.verify_integrity()

    @router.post("/corrections", response_model=LedgerRecord, status_code=status.HTTP_201_CREATED)
    def append_correction(payload: LedgerCorrectionRequest) -> LedgerRecord:
        try:
            return service.append_correction(payload)
        except LedgerError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @router.post("/replay/authorization/{decision_id}", response_model=AuthorizationReplayResult)
    def replay_authorization(
        decision_id: str,
        payload: AuthorizationReplayRequest | None = Body(default=None),
    ) -> AuthorizationReplayResult:
        return service.replay_authorization_decision(decision_id, payload)

    @router.post("/manual-overrides", response_model=ManualOverrideResult)
    def request_manual_override(payload: ManualOverrideRequest) -> ManualOverrideResult:
        return service.request_manual_override(payload)

    return router
