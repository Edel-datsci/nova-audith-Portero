from __future__ import annotations

from fastapi import APIRouter

from nova_auth.application.probe_service import ProbeEngineService
from nova_auth.domain.models import ProbeRecommendationRequest, ProbeRecommendationResult


def build_probes_router(service: ProbeEngineService) -> APIRouter:
    router = APIRouter(tags=["probes"])

    @router.post("/probes/recommend", response_model=ProbeRecommendationResult)
    def recommend_probe(payload: ProbeRecommendationRequest) -> ProbeRecommendationResult:
        return service.recommend(payload)

    return router
