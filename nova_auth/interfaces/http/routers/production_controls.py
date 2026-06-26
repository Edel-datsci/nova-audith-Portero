from __future__ import annotations

from fastapi import APIRouter

from nova_auth.application.production_controls_service import ProductionControlsService
from nova_auth.domain.models import (
    NetworkPolicyValidationResult,
    ProductionControlsStatus,
    ServiceIdentityProbeRequest,
    ServiceIdentityProbeResult,
)


def build_production_controls_router(service: ProductionControlsService) -> APIRouter:
    router = APIRouter(prefix="/production-controls", tags=["production-controls"])

    @router.get("/status", response_model=ProductionControlsStatus)
    def status() -> ProductionControlsStatus:
        return service.status()

    @router.get("/network-policy/validate", response_model=NetworkPolicyValidationResult)
    def validate_network_policy() -> NetworkPolicyValidationResult:
        return service.validate_network_policy()

    @router.post("/service-identity/verify", response_model=ServiceIdentityProbeResult)
    def verify_service_identity(payload: ServiceIdentityProbeRequest) -> ServiceIdentityProbeResult:
        return service.verify_service_identity_probe(payload)

    return router
