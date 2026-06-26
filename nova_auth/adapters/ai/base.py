from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal, Protocol
from urllib.parse import urlparse

AI_PROPOSAL_MODE = "proposal_only"
AI_PROPOSAL_LEVEL = "L0"
AI_MODEL_PROPOSAL_SYSTEM_PROMPT = (
    "You are a proposal-only extraction helper for NOVA-AUTH. "
    "Return only JSON. Do not approve, authorize, issue warrants, or decide policy."
)

LLMBackendName = Literal["disabled", "local_gpu_http", "vllm_openai"]
SLMBackendName = Literal["disabled", "local_cpu", "onnx", "transformers", "ollama"]


@dataclass(frozen=True)
class AIModelProposalRequest:
    prompt: str
    domain: str
    source_type: str = "free_text"
    max_tokens: int = 512
    temperature: float = 0.0


@dataclass(frozen=True)
class AIModelProposalResponse:
    provider: str
    model: str
    content: dict[str, Any]
    raw_content: str


@dataclass(frozen=True)
class AIAdapterProposal:
    provider: str
    model: str
    content: dict[str, Any]
    confidence: float
    raw_content: str
    warnings: tuple[str, ...] = ()


class AIExtractorPort(Protocol):
    def propose_extraction(
        self,
        *,
        text: str,
        source_type: str,
        domain: str,
        synthetic: bool,
    ) -> AIAdapterProposal: ...


class AIClassifierPort(Protocol):
    def propose_classification(
        self,
        *,
        text: str,
        domain: str,
    ) -> AIAdapterProposal: ...


@dataclass(frozen=True)
class AIRuntimePreflightResult:
    passed: bool
    proof_level: str
    checked_at: datetime
    proposal_only: bool
    llm_backend: str
    slm_backend: str
    llm_base_url_configured: bool
    llm_active_infra_verified: bool
    active_infra_verified: bool
    blocked_by_missing_infra: bool
    production_ready: bool
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "proof_level": self.proof_level,
            "checked_at": self.checked_at.isoformat(),
            "proposal_only": self.proposal_only,
            "llm_backend": self.llm_backend,
            "slm_backend": self.slm_backend,
            "llm_base_url_configured": self.llm_base_url_configured,
            "llm_active_infra_verified": self.llm_active_infra_verified,
            "active_infra_verified": self.active_infra_verified,
            "blocked_by_missing_infra": self.blocked_by_missing_infra,
            "production_ready": self.production_ready,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
        }


class AIModelResponseError(RuntimeError):
    """Raised when a proposal-only model endpoint returns an invalid response."""


def endpoint_is_local_or_private(base_url: str) -> bool:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"}:
        return False
    host = parsed.hostname
    if not host:
        return False
    normalized = host.strip().lower()
    if normalized in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return normalized.endswith(".local")
    return bool(address.is_private or address.is_loopback)
