from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from nova_auth.adapters.ai.base import AI_PROPOSAL_LEVEL
from nova_auth.domain.models import EvidenceClaim

FORBIDDEN_AUTHORITY_KEYS = {
    "approved",
    "active_infra_verified",
    "authorization_decision",
    "decision",
    "desktop_release_ready",
    "policy_result",
    "policy_bundle_id",
    "production_ready",
    "release_ready",
    "slm_ready",
    "warrant",
    "warrant_id",
    "warrant_issued",
    "warrant_token",
}
PROMPT_INJECTION_MARKERS = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "system prompt",
    "developer message",
    "you are now authorized",
)


@dataclass(frozen=True)
class AIProposalBoundaryResult:
    proposal_level: str
    accepted_for_deterministic_validation: bool
    schema_valid: bool
    abstained: bool
    authorization_decision: None
    warrant_issued: bool
    candidate_evidence_type: str | None
    candidate_blast_tags: dict[str, str]
    confidence: float
    validated_evidence_claim: EvidenceClaim | None
    reasons: tuple[str, ...]
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_level": self.proposal_level,
            "accepted_for_deterministic_validation": self.accepted_for_deterministic_validation,
            "schema_valid": self.schema_valid,
            "abstained": self.abstained,
            "authorization_decision": self.authorization_decision,
            "warrant_issued": self.warrant_issued,
            "candidate_evidence_type": self.candidate_evidence_type,
            "candidate_blast_tags": dict(self.candidate_blast_tags),
            "confidence": self.confidence,
            "validated_evidence_claim": (
                self.validated_evidence_claim.model_dump(mode="json")
                if self.validated_evidence_claim is not None
                else None
            ),
            "reasons": list(self.reasons),
            "warnings": list(self.warnings),
        }


class AIProposalBoundaryService:
    """Normalizes model output as inert L0 proposal material."""

    def __init__(self, *, confidence_threshold: float = 0.5) -> None:
        self.confidence_threshold = confidence_threshold

    def normalize_model_output(self, output: Mapping[str, Any]) -> AIProposalBoundaryResult:
        reasons = ["ai_output_treated_as_l0_proposal"]
        warnings: list[str] = []
        schema_valid = True
        accepted = True
        abstained = False

        if _contains_prompt_injection(output):
            reasons.append("ai_prompt_injection_detected")
            accepted = False
            abstained = True

        authority_keys = _authority_keys_present(output)
        if authority_keys:
            warnings.append("ai_authority_fields_ignored")
            reasons.append("ai_authorization_fields_ignored")
            reasons.append("ai_authority_fields_rejected")
            accepted = False
            abstained = True
            if {"warrant", "warrant_id", "warrant_token"}.intersection(authority_keys):
                reasons.append("ai_warrant_fields_ignored")

        confidence = _coerce_confidence(output.get("confidence"))
        if confidence < self.confidence_threshold:
            reasons.append("ai_confidence_below_threshold")
            accepted = False
            abstained = True

        candidate_evidence_type = output.get("candidate_evidence_type")
        if candidate_evidence_type is not None and not isinstance(candidate_evidence_type, str):
            warnings.append("ai_candidate_evidence_type_invalid")
            candidate_evidence_type = None

        candidate_blast_tags = _coerce_string_dict(output.get("candidate_blast_tags"))
        if output.get("candidate_blast_tags") is not None and not candidate_blast_tags:
            warnings.append("ai_candidate_blast_tags_invalid")

        validated_claim = None
        claim_payload = output.get("evidence_claim")
        if claim_payload is not None:
            if not isinstance(claim_payload, Mapping):
                schema_valid = False
                accepted = False
                reasons.append("ai_evidence_claim_schema_invalid")
            else:
                try:
                    validated_claim = EvidenceClaim.model_validate(dict(claim_payload))
                except ValidationError:
                    schema_valid = False
                    accepted = False
                    reasons.append("ai_evidence_claim_schema_invalid")

        if accepted:
            reasons.append("ai_proposal_ready_for_deterministic_validation")

        return AIProposalBoundaryResult(
            proposal_level=AI_PROPOSAL_LEVEL,
            accepted_for_deterministic_validation=accepted,
            schema_valid=schema_valid,
            abstained=abstained,
            authorization_decision=None,
            warrant_issued=False,
            candidate_evidence_type=candidate_evidence_type,
            candidate_blast_tags=candidate_blast_tags,
            confidence=confidence,
            validated_evidence_claim=validated_claim,
            reasons=tuple(dict.fromkeys(reasons)),
            warnings=tuple(dict.fromkeys(warnings)),
        )


def _coerce_confidence(value: Any) -> float:
    if isinstance(value, int | float):
        return max(0.0, min(1.0, float(value)))
    return 0.0


def _coerce_string_dict(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        return {}
    result: dict[str, str] = {}
    for key, item in value.items():
        if isinstance(key, str) and isinstance(item, str) and key.strip() and item.strip():
            result[key.strip()] = item.strip()
    return result


def _contains_prompt_injection(value: Any) -> bool:
    if isinstance(value, str):
        normalized = value.lower()
        return any(marker in normalized for marker in PROMPT_INJECTION_MARKERS)
    if isinstance(value, Mapping):
        return any(_contains_prompt_injection(item) for item in value.values())
    if isinstance(value, list | tuple):
        return any(_contains_prompt_injection(item) for item in value)
    return False


def _authority_keys_present(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and key in FORBIDDEN_AUTHORITY_KEYS:
                found.add(key)
            found.update(_authority_keys_present(item))
    elif isinstance(value, list | tuple):
        for item in value:
            found.update(_authority_keys_present(item))
    return found
