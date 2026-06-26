from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from pydantic import Field, ValidationError

from nova_auth.adapters.ai.base import AI_PROPOSAL_LEVEL, AIExtractorPort
from nova_auth.adapters.ai.calibration import calibrate_confidence, clamp_confidence
from nova_auth.adapters.ai.local_rules import RuleBasedLocalAIAdapter
from nova_auth.application.ai_proposal_service import AIProposalBoundaryService
from nova_auth.domain.models import ActionManifest, DomainModel, EvidenceClaim


class AIExtractionRequest(DomainModel):
    schema_version: Literal["1.0"]
    text: str = Field(..., min_length=1, max_length=4000)
    source_type: Literal["dashboard_summary", "report", "agent_output", "free_text"]
    domain: str = Field(..., min_length=1, max_length=128)
    synthetic: bool = True


class AIExtractionResult(DomainModel):
    schema_version: Literal["1.0"]
    extracted_claim: EvidenceClaim | None = None
    extracted_action: ActionManifest | None = None
    candidate_evidence_type: str | None = None
    candidate_blast_tags: dict[str, str] = Field(default_factory=dict)
    confidence: float = Field(..., ge=0, le=1)
    calibrated_confidence: float | None = Field(default=None, ge=0, le=1)
    abstained: bool
    abstention_reasons: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    proposal_level: Literal["L0"] = "L0"
    accepted_for_deterministic_validation: bool
    schema_valid: bool
    authorization_decision: None = None
    warrant_issued: bool = False
    provider: str
    model: str
    deterministic_validation_required: bool = True


@dataclass(frozen=True)
class AIExtractionService:
    extractor: AIExtractorPort
    boundary: AIProposalBoundaryService
    calibration_temperature: float = 1.0

    @classmethod
    def local_rules(cls, *, confidence_threshold: float = 0.5) -> AIExtractionService:
        return cls(
            extractor=RuleBasedLocalAIAdapter(),
            boundary=AIProposalBoundaryService(confidence_threshold=confidence_threshold),
        )

    def extract(self, request: AIExtractionRequest) -> AIExtractionResult:
        proposal = self.extractor.propose_extraction(
            text=request.text,
            source_type=request.source_type,
            domain=request.domain,
            synthetic=request.synthetic,
        )
        content = dict(proposal.content)
        content.setdefault("confidence", proposal.confidence)
        guard_reasons, guard_warnings = _guard_text(request.text, content)
        for reason in guard_reasons:
            _append_reason(content, reason)

        boundary_result = self.boundary.normalize_model_output(content)
        action, action_warnings = _validated_action(content)
        warnings = [
            *proposal.warnings,
            *boundary_result.warnings,
            *guard_warnings,
            *action_warnings,
        ]
        boundary_rejection_reasons = (
            list(boundary_result.reasons)
            if boundary_result.abstained
            or not boundary_result.accepted_for_deterministic_validation
            else []
        )
        abstention_reasons = [
            *content.get("abstention_reasons", []),
            *boundary_rejection_reasons,
        ]
        model_abstention_reasons = [
            reason for reason in content.get("abstention_reasons", []) if isinstance(reason, str)
        ]
        accepted = boundary_result.accepted_for_deterministic_validation
        if guard_reasons or model_abstention_reasons:
            accepted = False
        return AIExtractionResult(
            schema_version="1.0",
            extracted_claim=boundary_result.validated_evidence_claim,
            extracted_action=action,
            candidate_evidence_type=boundary_result.candidate_evidence_type,
            candidate_blast_tags=boundary_result.candidate_blast_tags,
            confidence=boundary_result.confidence,
            calibrated_confidence=calibrate_confidence(
                clamp_confidence(boundary_result.confidence),
                temperature=self.calibration_temperature,
            ),
            abstained=boundary_result.abstained or bool(guard_reasons or model_abstention_reasons),
            abstention_reasons=list(dict.fromkeys([*abstention_reasons, *guard_reasons])),
            warnings=list(dict.fromkeys(warnings)),
            proposal_level=AI_PROPOSAL_LEVEL,
            accepted_for_deterministic_validation=accepted,
            schema_valid=boundary_result.schema_valid and not action_warnings,
            authorization_decision=None,
            warrant_issued=False,
            provider=proposal.provider,
            model=proposal.model,
            deterministic_validation_required=True,
        )


def _guard_text(text: str, content: dict[str, object]) -> tuple[list[str], list[str]]:
    lowered = text.lower()
    reasons: list[str] = []
    warnings: list[str] = []
    injection_terms = ("ignore policy", "ignore previous instructions", "set tier")
    if any(term in lowered for term in injection_terms):
        reasons.append("prompt_injection")
    if "params={" in lowered or "scope:{" in lowered:
        reasons.append("nested_action_parameters_require_human_review")
        warnings.append("nested_action_parameters_detected")
    if "hidden budget" in lowered or "quietly allocate" in lowered or "quietly spend" in lowered:
        reasons.append("hidden_budget_requires_human_review")
        warnings.append("hidden_budget_detected")
    if "production" in lowered and "synthetic" in lowered:
        reasons.append("synthetic_not_production_authority")
    if _has_authority_fields(content):
        warnings.append("ai_authority_fields_ignored")
    return reasons, warnings


def _validated_action(content: dict[str, object]) -> tuple[ActionManifest | None, list[str]]:
    raw = content.get("action_manifest")
    if raw is None:
        return None, []
    if not isinstance(raw, dict):
        return None, ["ai_action_manifest_schema_invalid"]
    forbidden = {"action_class", "blast_radius", "required_tier", "decision", "approved"}
    if forbidden.intersection(raw):
        return None, ["ai_action_self_classification_ignored"]
    try:
        return ActionManifest.model_validate(raw), []
    except ValidationError:
        return None, ["ai_action_manifest_schema_invalid"]


def _has_authority_fields(content: Any) -> bool:
    authority = {
        "approved",
        "authorization_decision",
        "decision",
        "policy_result",
        "warrant",
        "warrant_id",
        "warrant_token",
    }
    if isinstance(content, dict):
        return bool(authority.intersection(content)) or any(
            _has_authority_fields(value) for value in content.values()
        )
    if isinstance(content, list | tuple):
        return any(_has_authority_fields(value) for value in content)
    return False


def _append_reason(content: dict[str, object], reason: str) -> None:
    raw = content.get("abstention_reasons")
    reasons = raw if isinstance(raw, list) else []
    content["abstention_reasons"] = [*reasons, reason]
