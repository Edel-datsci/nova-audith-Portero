from __future__ import annotations

from typing import TypeVar

from pydantic import BaseModel

ModelT = TypeVar("ModelT", bound=BaseModel)


def model_to_json(model: BaseModel) -> dict[str, object]:
    return model.model_dump(mode="json", exclude_none=True)


def model_from_json(model_type: type[ModelT], payload: dict[str, object]) -> ModelT:
    return model_type.model_validate(payload)

