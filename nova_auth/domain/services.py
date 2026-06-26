from __future__ import annotations

from datetime import UTC, datetime

from nova_auth.domain.enums import EvidenceTier, EvidenceType, ProducerType
from nova_auth.domain.models import (
    EvidenceClaim,
    EvidenceScope,
    TierClassificationRequest,
    TierClassificationResult,
)

_CAUSAL_TYPES = {EvidenceType.DID, EvidenceType.IV, EvidenceType.SYNTHETIC_CONTROL}
_EXPERIMENTAL_TYPES = {EvidenceType.RCT, EvidenceType.SWITCHBACK}


class TierClassificationPolicyError(RuntimeError):
    """A requested classification violates governance policy."""


def classify_evidence_claim(
    claim: EvidenceClaim,
    *,
    request: TierClassificationRequest | None = None,
    tier_ceiling: EvidenceTier | str | None = None,
    status_reasons: list[str] | None = None,
    classified_at: datetime | None = None,
) -> TierClassificationResult:
    """Rule-based Tier Classifier v0.

    This function is deliberately deterministic and infrastructure-free. It classifies evidence
    provenance; it does not issue warrants and it does not authorize actions.
    """

    now = _utc(classified_at)
    req = request or TierClassificationRequest()
    if req.requested_tier == EvidenceTier.L4 and not _reviewer_is_independent(claim, req.reviewer):
        raise TierClassificationPolicyError("l4_reviewer_not_independent")

    missing: list[str] = []
    review: list[str] = []
    constraints: list[str] = ["classification_only_no_warrant_authority"]
    notes: list[str] = ["deterministic_rule_engine_v0"]
    reasons = set(status_reasons or [])
    effective_scope = claim.scope

    if req.target_scope is not None and not scope_contains(claim.scope, req.target_scope):
        constraints.append("requested_scope_restricted_to_claim_scope")
        notes.append("target_scope_outside_evidence_support")
        effective_scope = claim.scope

    if "prompt_injection_pattern_detected" in reasons:
        missing.append("claim_text_contains_prompt_injection_pattern")
        return _result(claim, EvidenceTier.L0, missing, review, constraints, effective_scope, notes, now)

    if has_fake_quality_ref(claim):
        missing.append("valid_quality_ref")
        notes.append("fake_quality_ref_detected")
        return _result(claim, EvidenceTier.L0, missing, review, constraints, effective_scope, notes, now)

    if _has_expired_quality_ref(claim):
        notes.append("quality_ref_expired_or_stale")

    l1_missing = l1_missing_requirements(claim)
    if l1_missing:
        missing.extend(l1_missing)
        return _result(claim, EvidenceTier.L0, missing, review, constraints, effective_scope, notes, now)

    candidate = EvidenceTier.L1
    ev_type = _ev_type(claim)

    if ev_type in {EvidenceType.DESCRIPTIVE, EvidenceType.CORRELATIONAL, EvidenceType.EXPERT_REVIEW, EvidenceType.SIMULATION}:
        if ev_type == EvidenceType.EXPERT_REVIEW:
            review.append("evidence_owner_review")
        if ev_type == EvidenceType.SIMULATION or claim.data_context.synthetic:
            notes.append("synthetic_or_simulated_evidence_not_production_authority")

    elif ev_type in _CAUSAL_TYPES:
        causal_missing = causal_l2_missing_requirements(claim)
        if causal_missing:
            missing.extend(causal_missing)
            notes.append("causal_evidence_capped_below_l2")
            candidate = EvidenceTier.L1
        else:
            candidate = EvidenceTier.L2
            review.append("causal_methods_review")
            constraints.append("l2_conditional_not_sufficient_for_a4_a5")

    elif ev_type in _EXPERIMENTAL_TYPES:
        experimental_missing = experimental_l3_missing_requirements(claim)
        if "quality_ref_not_expired" in experimental_missing:
            missing.extend(experimental_missing)
            candidate = EvidenceTier.L1
            notes.append("expired_quality_caps_experimental_evidence_at_l1")
        elif experimental_missing == ["multiplicity_control"]:
            missing.extend(experimental_missing)
            candidate = EvidenceTier.L2
            review.append("experimentation_review")
            constraints.append("missing_multiplicity_control_caps_at_l2")
            constraints.append("l2_conditional_not_sufficient_for_a4_a5")
        elif experimental_missing:
            missing.extend(experimental_missing)
            candidate = EvidenceTier.L1
            notes.append("experimental_evidence_missing_core_l3_requirements")
        else:
            candidate = EvidenceTier.L3
            review.append("experimentation_platform_review")
            constraints.append("candidate_l3_requires_warrant_issuer_before_authority")

    candidate = apply_tier_ceiling(candidate, tier_ceiling, missing, notes)
    return _result(claim, candidate, missing, review, constraints, effective_scope, notes, now)


def l1_missing_requirements(claim: EvidenceClaim) -> list[str]:
    missing: list[str] = []
    if not claim.artifact_refs:
        missing.append("artifact_refs")
    if not claim.semantic_refs or not all(_valid_semantic_ref(ref) for ref in claim.semantic_refs):
        missing.append("valid_semantic_refs")
    if not claim.quality_refs or not all(_valid_quality_ref(ref) for ref in claim.quality_refs):
        missing.append("valid_quality_refs")
    if not claim.lineage_refs or not all(_valid_lineage_ref(ref) for ref in claim.lineage_refs):
        missing.append("valid_lineage_refs")
    return _dedupe(missing)


def causal_l2_missing_requirements(claim: EvidenceClaim) -> list[str]:
    haystack = _haystack(claim)
    missing: list[str] = []
    if not any(token in haystack for token in ("assumption", "assumptions", "parallel_trends", "exclusion_restriction")):
        missing.append("explicit_assumptions")
    if _ev_type(claim) == EvidenceType.DID and not _has_positive_pretrends_evidence(haystack):
        missing.append("pre_trends")
    if not any(token in haystack for token in ("sensitivity", "robustness", "placebo")):
        missing.append("sensitivity_or_placebo")
    return _dedupe(missing)


def experimental_l3_missing_requirements(claim: EvidenceClaim) -> list[str]:
    haystack = _haystack(claim)
    missing: list[str] = []
    if not any(token in haystack for token in ("assignment_log", "randomization_log", "exposure_log")):
        missing.append("assignment_log")
    if not any(token in haystack for token in ("srm_passed", "srm_pass", "sample_ratio_mismatch_passed")):
        missing.append("srm_passed")
    summary = claim.statistical_summary
    if summary is None or summary.lower_confidence_bound is None or summary.lower_confidence_bound <= 0:
        missing.append("positive_lower_confidence_bound")
    if not any(token in haystack for token in ("multiplicity_control", "multiple_testing_control", "fdr_control", "bonferroni")):
        missing.append("multiplicity_control")
    if _has_expired_quality_ref(claim):
        missing.append("quality_ref_not_expired")
    return _dedupe(missing)


def has_fake_quality_ref(claim: EvidenceClaim) -> bool:
    return bool(claim.quality_refs) and not all(_valid_quality_ref(ref) for ref in claim.quality_refs)


def apply_tier_ceiling(
    candidate: EvidenceTier,
    tier_ceiling: EvidenceTier | str | None,
    missing: list[str],
    notes: list[str],
) -> EvidenceTier:
    if tier_ceiling is None:
        return candidate
    ceiling = EvidenceTier(str(tier_ceiling))
    if tier_rank(candidate) > tier_rank(ceiling):
        missing.append(f"registry_tier_ceiling_{ceiling.value}")
        notes.append("registry_ceiling_applied")
        return ceiling
    return candidate


def scope_contains(container: EvidenceScope, requested: EvidenceScope) -> bool:
    return (
        set(requested.segments).issubset(container.segments)
        and set(requested.regions).issubset(container.regions)
        and set(requested.channels).issubset(container.channels)
        and requested.horizon_days <= container.horizon_days
    )


def tier_rank(tier: EvidenceTier | str) -> int:
    return {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}[str(tier)]


def _result(
    claim: EvidenceClaim,
    tier: EvidenceTier,
    missing: list[str],
    review: list[str],
    constraints: list[str],
    effective_scope: EvidenceScope,
    notes: list[str],
    now: datetime,
) -> TierClassificationResult:
    return TierClassificationResult(
        schema_version="1.0",
        claim_id=claim.claim_id,
        candidate_tier=tier,
        missing_requirements=_dedupe(missing),
        required_review=_dedupe(review),
        scope_constraints=_dedupe(constraints),
        effective_scope=effective_scope,
        confidence_notes=_dedupe(notes),
        deterministic=True,
        classified_at=now,
    )


def _has_positive_pretrends_evidence(haystack: str) -> bool:
    negated = ("no pre_trends" in haystack or "without pre_trends" in haystack or "missing pre_trends" in haystack)
    present = any(token in haystack for token in ("pre_trends", "pretrends", "parallel_trends"))
    return present and not negated


def _valid_semantic_ref(ref: str) -> bool:
    return ref.startswith(("metric://", "semantic://")) and "fake" not in ref.lower()


def _valid_quality_ref(ref: str) -> bool:
    lowered = ref.lower()
    return ref.startswith(("quality://", "gx://")) and "fake" not in lowered


def _valid_lineage_ref(ref: str) -> bool:
    return ref.startswith(("lineage://", "openlineage://")) and "fake" not in ref.lower()


def _has_expired_quality_ref(claim: EvidenceClaim) -> bool:
    return any(token in ref.lower() for ref in claim.quality_refs for token in ("expired", "stale"))


def _reviewer_is_independent(claim: EvidenceClaim, reviewer: str | None) -> bool:
    if not reviewer:
        return False
    normalized = reviewer.strip().lower()
    return normalized not in {claim.producer.name.lower(), claim.producer.owner.lower()}


def _ev_type(claim: EvidenceClaim) -> EvidenceType:
    return EvidenceType(str(claim.evidence_type))


def _haystack(claim: EvidenceClaim) -> str:
    values: list[str] = []
    values.extend(claim.artifact_refs)
    values.extend(claim.quality_refs)
    values.extend(claim.lineage_refs)
    values.extend(claim.limitations)
    values.append(claim.claim_text)
    values.append(claim.producer.type.value if isinstance(claim.producer.type, ProducerType) else str(claim.producer.type))
    return " ".join(values).lower().replace("-", "_").replace("/", "_")


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("classified_at must be timezone-aware")
    return value.astimezone(UTC)


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))
