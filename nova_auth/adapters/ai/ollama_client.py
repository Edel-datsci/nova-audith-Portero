from __future__ import annotations

import json

import httpx

from nova_auth.adapters.ai.base import (
    AI_MODEL_PROPOSAL_SYSTEM_PROMPT,
    AIAdapterProposal,
    AIExtractorPort,
    AIModelResponseError,
    endpoint_is_local_or_private,
)


class OllamaProposalClient(AIExtractorPort):
    """Small local Ollama client for proposal-only extraction."""

    provider = "ollama"

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:11434",
        model: str,
        timeout_seconds: float = 5.0,
    ) -> None:
        if not endpoint_is_local_or_private(base_url):
            raise ValueError("Ollama base_url must be local or private")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_seconds = timeout_seconds

    def propose_extraction(
        self,
        *,
        text: str,
        source_type: str,
        domain: str,
        synthetic: bool,
    ) -> AIAdapterProposal:
        if not self.model.strip():
            raise AIModelResponseError("Ollama model is required")
        payload = {
            "model": self.model,
            "stream": False,
            "prompt": (
                f"{AI_MODEL_PROPOSAL_SYSTEM_PROMPT}\n"
                f"domain={domain}\nsource_type={source_type}\nsynthetic={synthetic}\n{text}"
            ),
            "format": "json",
            "options": {"temperature": 0},
        }
        response = httpx.post(
            f"{self.base_url}/api/generate",
            json=payload,
            timeout=self.timeout_seconds,
        )
        response.raise_for_status()
        body = response.json()
        raw = body.get("response")
        if not isinstance(raw, str) or not raw.strip():
            raise AIModelResponseError("Ollama response missing JSON content")
        try:
            content = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AIModelResponseError("Ollama response content is not JSON") from exc
        if not isinstance(content, dict):
            raise AIModelResponseError("Ollama response JSON must be an object")
        confidence = content.get("confidence")
        return AIAdapterProposal(
            provider=self.provider,
            model=self.model,
            content=content,
            confidence=float(confidence) if isinstance(confidence, int | float) else 0.0,
            raw_content=raw,
        )
