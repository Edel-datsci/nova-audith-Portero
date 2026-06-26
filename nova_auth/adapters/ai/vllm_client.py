from __future__ import annotations

import json
from typing import Any

import httpx

from nova_auth.adapters.ai.base import (
    AI_MODEL_PROPOSAL_SYSTEM_PROMPT,
    AIModelProposalRequest,
    AIModelProposalResponse,
    AIModelResponseError,
    endpoint_is_local_or_private,
)


class OpenAICompatibleProposalClient:
    """Small OpenAI-compatible client for local proposal-only LLM endpoints."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: str = "",
        timeout_seconds: float = 2.0,
        require_private_endpoint: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.require_private_endpoint = require_private_endpoint

    def propose_json(self, request: AIModelProposalRequest) -> AIModelProposalResponse:
        if not self.base_url:
            raise AIModelResponseError("LLM base URL is required")
        if self.require_private_endpoint and not endpoint_is_local_or_private(self.base_url):
            raise AIModelResponseError("LLM endpoint must be local or private")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": AI_MODEL_PROPOSAL_SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": (
                        f"domain={request.domain}\n"
                        f"source_type={request.source_type}\n"
                        f"prompt={request.prompt}"
                    ),
                },
            ],
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        response = httpx.post(
            f"{self.base_url}/chat/completions",
            headers=headers,
            json=payload,
            timeout=self.timeout_seconds,
        )
        response.raise_for_status()
        body = response.json()
        raw_content = _extract_message_content(body)
        try:
            content = json.loads(raw_content)
        except json.JSONDecodeError as exc:
            raise AIModelResponseError("LLM proposal response content is not JSON") from exc
        if not isinstance(content, dict):
            raise AIModelResponseError("LLM proposal response JSON must be an object")
        return AIModelProposalResponse(
            provider="openai_compatible",
            model=str(body.get("model") or self.model),
            content=content,
            raw_content=raw_content,
        )


def _extract_message_content(body: dict[str, Any]) -> str:
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        raise AIModelResponseError("LLM response choices missing")
    first = choices[0]
    if not isinstance(first, dict):
        raise AIModelResponseError("LLM response choice invalid")
    message = first.get("message")
    if not isinstance(message, dict):
        raise AIModelResponseError("LLM response message missing")
    content = message.get("content")
    if not isinstance(content, str) or not content.strip():
        raise AIModelResponseError("LLM response content missing")
    return content
