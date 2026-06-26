from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from nova_auth.application.action_service import ActionRegistryError, ActionRegistryService
from nova_auth.domain.models import (
    ActionClassificationRequest,
    ActionTypeRecord,
    ActionTypeRegistration,
    BlastClassificationResult,
)


def build_actions_router(action_service: ActionRegistryService) -> APIRouter:
    router = APIRouter(prefix="/actions", tags=["actions"])

    @router.post("/register_type", response_model=ActionTypeRecord, status_code=status.HTTP_201_CREATED)
    def register_action_type(payload: ActionTypeRegistration) -> ActionTypeRecord:
        try:
            return action_service.register_type(payload)
        except ActionRegistryError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @router.get("/types", response_model=list[ActionTypeRecord])
    def list_action_types() -> list[ActionTypeRecord]:
        return action_service.list_types()

    @router.get("/types/{action_type}", response_model=ActionTypeRecord)
    def get_action_type(action_type: str) -> ActionTypeRecord:
        record = action_service.get_type(action_type)
        if record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="action_type_not_found")
        return record

    @router.post("/classify", response_model=BlastClassificationResult)
    def classify_action(payload: ActionClassificationRequest) -> BlastClassificationResult:
        return action_service.classify_action(payload)

    return router
