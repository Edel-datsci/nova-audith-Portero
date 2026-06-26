from __future__ import annotations

from fastapi import APIRouter

from nova_auth.application.ai_extraction_service import (
    AIExtractionRequest,
    AIExtractionResult,
    AIExtractionService,
)


def build_ai_router(service: AIExtractionService) -> APIRouter:
    router = APIRouter(tags=["ai"])

    @router.post("/ai/extract", response_model=AIExtractionResult)
    def extract(request: AIExtractionRequest) -> AIExtractionResult:
        return service.extract(request)

    return router
