from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from nova_auth.application.dashboard_service import DashboardReportError, DashboardService
from nova_auth.domain.models import DashboardExport, GovernanceDashboardReport, WacrMetric


def build_reports_router(service: DashboardService) -> APIRouter:
    router = APIRouter(prefix="/reports", tags=["reports"])

    @router.get("/governance", response_model=GovernanceDashboardReport)
    def governance_report(
        scope_domain: str | None = None,
        expiry_window_days: int = Query(default=14, ge=0, le=365),
    ) -> GovernanceDashboardReport:
        return service.build_report(scope_domain=scope_domain, expiry_window_days=expiry_window_days)

    @router.get("/wacr", response_model=WacrMetric)
    def wacr(scope_domain: str | None = None) -> WacrMetric:
        return service.build_report(scope_domain=scope_domain).wacr

    @router.get("/governance/export", response_model=DashboardExport)
    def export_governance_report(
        format: str = Query(default="markdown", pattern="^(markdown|csv)$"),
        scope_domain: str | None = None,
    ) -> DashboardExport:
        try:
            return service.export_report(export_format=format, scope_domain=scope_domain)
        except DashboardReportError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return router
