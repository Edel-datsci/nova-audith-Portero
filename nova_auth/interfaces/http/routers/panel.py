from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, HTTPException, Query, Response, status
from pydantic import BaseModel, Field

from nova_auth.application.dashboard_service import DashboardService
from nova_auth.application.ledger_service import LedgerService
from nova_auth.application.mode_service import DomainModeError, DomainModeService
from nova_auth.application.warrant_service import WarrantIssuerService, WarrantNotFoundError
from nova_auth.domain.enums import AuditEventType, EnforcementMode
from nova_auth.domain.models import (
    Actor,
    DomainModeChangeRequest,
    WarrantRevocationRequest,
)
from nova_auth.interfaces.desktop_audit_export import build_audit_export_zip
from nova_auth.interfaces.http.panel_security import (
    PANEL_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    PanelSessionManager,
)

DECISION_KINDS = ("ALLOW", "DENY", "PROBE", "DEGRADE", "HUMAN_APPROVAL")
ONBOARDING_FILE = "panel_onboarding.json"

# The desktop SMB owner is the sole governance approver on their own machine. Panel
# mutations therefore act as this fixed, ledgered identity; the confirmation dialog in
# the panel is the explicit approval the mode service requires (recorded as ticket).
PANEL_OWNER_ACTOR = Actor(type="user", id="panel_owner", roles=["platform_admin"])


class PanelModeChange(BaseModel):
    mode: EnforcementMode
    reason: str = Field(min_length=8, max_length=500)


class PanelRevocation(BaseModel):
    reason: str = Field(min_length=8, max_length=500)


class PanelOnboarding(BaseModel):
    language: str = Field(pattern="^(es|en)$")
    mode: EnforcementMode


class PanelBackupRequest(BaseModel):
    password: str = Field(min_length=1, max_length=200)


def build_panel_router(  # noqa: PLR0915
    *,
    session_manager: PanelSessionManager,
    ledger_service: LedgerService,
    dashboard_service: DashboardService,
    mode_service: DomainModeService,
    warrant_service: WarrantIssuerService,
    data_dir: str | Path,
    default_domain: str,
    desktop_keystore: Any | None = None,
    app_summary: dict[str, Any] | None = None,
) -> APIRouter:
    """Governance panel API (40A read-only + 40B governed mutations).

    Every mutation delegates to the SAME application services the public API already
    uses (identical validation, versioning, and ledger events); the panel adds session
    plus Origin/Host gating on top and never bypasses PEP/PDP — it cannot execute
    actions at all, only adjust governance state through governed services.
    """

    router = APIRouter(prefix="/panel", tags=["panel"])
    root = Path(data_dir)

    @router.post("/session")
    def exchange_session(
        response: Response,
        payload: dict[str, str] = Body(...),
    ) -> dict[str, Any]:
        session_id = session_manager.exchange(str(payload.get("token", "")))
        if session_id is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="panel_token_invalid_used_or_expired",
            )
        response.set_cookie(
            key=PANEL_COOKIE_NAME,
            value=session_id,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            samesite="strict",
            path="/panel",
        )
        return {"ok": True, "expires_in_seconds": SESSION_TTL_SECONDS}

    # ------------------------------------------------------------------ read-only --

    @router.get("/api/summary")
    def summary(window_days: int = Query(default=7, ge=1, le=365)) -> dict[str, Any]:
        return _summary(window_days)

    def _summary(window_days: int) -> dict[str, Any]:
        now = datetime.now(UTC)
        since = now - timedelta(days=window_days)
        counts = {kind: 0 for kind in DECISION_KINDS}
        would_deny = 0
        blocked_value = 0.0
        for event in ledger_service.list_events():
            if event.occurred_at < since:
                continue
            if event.event_type == AuditEventType.WOULD_DENY_RECORDED:
                would_deny += 1
                continue
            if event.event_type != AuditEventType.AUTHORIZATION_DECIDED:
                continue
            decision = str(event.metadata.get("decision", ""))
            if decision in counts:
                counts[decision] += 1
            if decision in {"DENY", "PROBE"}:
                value = event.metadata.get("action_value")
                if isinstance(value, (int, float)):
                    blocked_value += float(value)
        report = dashboard_service.build_report()
        return {
            "schema_version": "1.0",
            "generated_at": now.isoformat(),
            "window_days": window_days,
            "decisions": {**counts, "total": sum(counts.values())},
            "would_deny_recorded": would_deny,
            "blocked_or_probed_value": blocked_value,
            "wacr": report.wacr.model_dump(mode="json"),
            "high_blast_no_warrant_count": report.high_blast_no_warrant_count,
            "warrants_expiring_soon_count": len(report.warrants_expiring_soon),
            "risk_flags": list(report.risk_flags),
        }

    @router.get("/api/decisions")
    def decisions(
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        decision: str | None = Query(default=None),
    ) -> dict[str, Any]:
        rows: list[dict[str, Any]] = []
        events = [
            event
            for event in ledger_service.list_events()
            if event.event_type == AuditEventType.AUTHORIZATION_DECIDED
        ]
        events.sort(key=lambda item: item.occurred_at, reverse=True)
        for event in events:
            kind = str(event.metadata.get("decision", ""))
            if decision and kind != decision.upper():
                continue
            rows.append(
                {
                    "event_id": event.event_id,
                    "occurred_at": event.occurred_at.isoformat(),
                    "decision": kind,
                    "action_id": event.metadata.get("action_id"),
                    "action_type": event.metadata.get("action_type"),
                    "domain": event.metadata.get("domain"),
                    "action_class": event.metadata.get("action_class"),
                    "effective_mode": event.metadata.get("effective_mode"),
                    "warrant_id": event.metadata.get("warrant_id"),
                    "warrant_tier": event.metadata.get("warrant_tier"),
                    "action_value": event.metadata.get("action_value"),
                    "reasons": [
                        reason
                        for reason in str(event.metadata.get("reasons", "")).split("|")
                        if reason
                    ],
                }
            )
        total = len(rows)
        return {
            "schema_version": "1.0",
            "total": total,
            "offset": offset,
            "limit": limit,
            "items": rows[offset : offset + limit],
        }

    @router.get("/api/warrants")
    def warrants(expiry_window_days: int = Query(default=14, ge=0, le=365)) -> dict[str, Any]:
        report = dashboard_service.build_report(expiry_window_days=expiry_window_days)
        return {
            "schema_version": "1.0",
            "generated_at": report.generated_at.isoformat(),
            "expiring_soon": [
                entry.model_dump(mode="json") for entry in report.warrants_expiring_soon
            ],
            "action_warrant_map": [
                entry.model_dump(mode="json") for entry in report.action_warrant_map
            ],
            "top_denied_actions": [
                entry.model_dump(mode="json") for entry in report.top_denied_actions
            ],
            "top_probe_opportunities": [
                entry.model_dump(mode="json") for entry in report.top_probe_opportunities
            ],
            "l2_usage": report.l2_usage.model_dump(mode="json"),
        }

    @router.get("/api/modes")
    def list_modes() -> dict[str, Any]:
        return {
            "default_domain": default_domain,
            "domains": [config.model_dump(mode="json") for config in mode_service.list()],
        }

    @router.get("/api/onboarding")
    def onboarding_status() -> dict[str, Any]:
        state = _read_json(root / ONBOARDING_FILE)
        current = mode_service.get(default_domain)
        return {
            "completed": state.get("completed") is True,
            "language": state.get("language", "es"),
            "default_domain": default_domain,
            "current_mode": str(current.mode) if current else None,
            "data_dir": str(root),
            "keystore_backend": getattr(desktop_keystore, "backend_name", None),
        }

    # ------------------------------------------------------- governed mutations --

    @router.post("/api/modes/{domain}")
    def change_mode(domain: str, payload: PanelModeChange) -> dict[str, Any]:
        request = DomainModeChangeRequest(
            schema_version="1.0",
            mode=payload.mode,
            changed_by=PANEL_OWNER_ACTOR,
            reason=payload.reason,
            approval_ticket=f"PANEL-OWNER-CONFIRMED-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}",
        )
        try:
            config = mode_service.set_mode(domain, request)
        except DomainModeError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        return {"ok": True, "domain": domain, "mode": str(config.mode), "version": config.version}

    @router.post("/api/warrants/{warrant_id}/revoke")
    def revoke_warrant(warrant_id: str, payload: PanelRevocation) -> dict[str, Any]:
        request = WarrantRevocationRequest(
            reason=payload.reason,
            revoked_by=PANEL_OWNER_ACTOR.id,
        )
        try:
            result = warrant_service.revoke(warrant_id, request)
        except WarrantNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="warrant_not_found"
            ) from exc
        return {"ok": True, "warrant_id": warrant_id, "result": result.model_dump(mode="json")}

    @router.post("/api/onboarding")
    def complete_onboarding(payload: PanelOnboarding) -> dict[str, Any]:
        request = DomainModeChangeRequest(
            schema_version="1.0",
            mode=payload.mode,
            changed_by=PANEL_OWNER_ACTOR,
            reason="First-run onboarding: owner selected the initial enforcement mode.",
            approval_ticket=f"PANEL-ONBOARDING-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}",
        )
        try:
            config = mode_service.set_mode(default_domain, request)
        except DomainModeError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        state = {
            "completed": True,
            "language": payload.language,
            "mode": str(config.mode),
            "completed_at": datetime.now(UTC).isoformat(),
        }
        root.mkdir(parents=True, exist_ok=True)
        (root / ONBOARDING_FILE).write_text(
            json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return {"ok": True, **state}

    @router.post("/api/keystore/backup")
    def keystore_backup(payload: PanelBackupRequest) -> dict[str, Any]:
        if desktop_keystore is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="desktop_keystore_not_active_in_this_runtime_mode",
            )
        from nova_auth.adapters.signing.desktop_keystore import DesktopKeystoreError

        target = root / "backups" / (
            f"keystore_backup_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.json"
        )
        try:
            desktop_keystore.export_backup(target, payload.password)
        except DesktopKeystoreError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return {"ok": True, "backup_path": str(target)}

    @router.post("/api/value-report")
    def value_report(window_days: int = Query(default=7, ge=1, le=365)) -> dict[str, Any]:
        body = _summary(window_days)
        report = {
            "schema_version": "1.0",
            "report_type": "nova_auth_panel_value_report",
            **body,
            "production_ready": False,
        }
        target = root / "reports" / (
            f"value_report_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.json"
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return {"ok": True, "report_path": str(target), "report": report}

    @router.post("/api/audit-export")
    def audit_export() -> dict[str, Any]:
        # 38G export: writes a local, hash-manifested ZIP artifact. It changes no
        # authorization state, so it is permitted on the panel surface.
        now = datetime.now(UTC)
        target = root / "exports" / f"audit_export_{now.strftime('%Y%m%d_%H%M%S')}.zip"
        result = build_audit_export_zip(
            ledger_service.records(),
            target,
            app_summary=app_summary or {},
            generated_at=now,
        )
        manifest = result.get("manifest") or {}
        return {
            "ok": True,
            "export_path": str(target),
            "event_count": result.get("event_count", 0),
            "audit_chain_head": manifest.get("audit_chain_head", ""),
            "secret_scan_passed": result.get("secret_scan_passed", False),
        }

    return router


def _read_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}
