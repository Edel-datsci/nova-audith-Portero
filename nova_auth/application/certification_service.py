from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.ports import EvidenceRegistryPort, LedgerPort
from nova_auth.domain.enums import AuditEventType, EvidenceClaimStatus, EvidenceTier, EvidenceType
from nova_auth.domain.models import (
    Actor,
    AuditEvent,
    CertificationChecklistItem,
    EvidenceScope,
    ExperimentCertificationRequest,
    ExperimentCertificationResult,
    canonical_json,
)
from nova_auth.domain.services import scope_contains, tier_rank


class CertificationError(RuntimeError):
    """Certification request cannot be evaluated safely."""


@dataclass(frozen=True)
class CertificationService:
    """Deterministic L3/L4 certification gate.

    The tier classifier says what the evidence *appears* to be. This module decides whether
    an experimental claim is certified strongly enough to support L3/L4 warrant issuance.
    It is deliberately conservative and infrastructure-free.
    """

    evidence_registry: EvidenceRegistryPort
    ledger: LedgerPort

    def certify(
        self,
        request: ExperimentCertificationRequest,
        *,
        certified_at: datetime | None = None,
    ) -> ExperimentCertificationResult:
        now = _utc(certified_at or request.created_at)
        record = self.evidence_registry.get(request.claim_id)
        if record is None:
            raise CertificationError("claim_not_found")
        if record.status in {EvidenceClaimStatus.QUARANTINED, EvidenceClaimStatus.REJECTED}:
            raise CertificationError("claim_not_certifiable")
        if record.classification is None:
            raise CertificationError("claim_not_classified")
        if record.trust_assessment is not None:
            trust = record.trust_assessment
            if trust.tier_ceiling is not None and tier_rank(trust.tier_ceiling) < tier_rank(EvidenceTier.L3):
                raise CertificationError("trust_tier_ceiling_below_l3")
            if not (trust.semantic_refs_valid and trust.quality_refs_valid and trust.lineage_refs_valid):
                raise CertificationError("trust_primitives_not_all_valid")

        claim = record.claim
        requested = EvidenceTier(str(request.requested_tier))
        classification_tier = EvidenceTier(str(record.classification.candidate_tier))
        reasons: list[str] = ["deterministic_certification_v0"]
        missing: list[str] = []
        checklist: list[CertificationChecklistItem] = []

        def check(name: str, passed: bool, pass_reason: str, fail_reason: str) -> None:
            reason = pass_reason if passed else fail_reason
            checklist.append(CertificationChecklistItem(name=name, passed=passed, reason=reason))
            reasons.append(reason)
            if not passed:
                missing.append(name)

        # Scope is never expanded by certification. If target exceeds evidence, certify only the evidence scope.
        effective_scope = claim.scope
        scope_narrowed = False
        if request.target_scope is not None:
            if scope_contains(claim.scope, request.target_scope):
                effective_scope = request.target_scope
                reasons.append("target_scope_contained")
            else:
                effective_scope = _intersect_scope(claim.scope, request.target_scope)
                scope_narrowed = True
                reasons.append("requested_scope_restricted_to_claim_scope")

        experimental_type = EvidenceType(str(claim.evidence_type)) in {EvidenceType.RCT, EvidenceType.SWITCHBACK}
        check("experimental_design", experimental_type, "experimental_design_supported", "experimental_design_required")
        check(
            "classifier_candidate_l3_or_higher",
            tier_rank(classification_tier) >= tier_rank(EvidenceTier.L3),
            "classifier_candidate_l3_or_higher",
            "classifier_candidate_below_l3",
        )
        check("srm_passed", request.srm_passed, "srm_passed", "srm_failed")
        check(
            "assignment_log_present",
            bool(request.assignment_log_ref),
            "assignment_log_present",
            "assignment_log_missing",
        )
        check(
            "instrumentation_audited",
            request.instrumentation_audited,
            "instrumentation_audited",
            "instrumentation_not_audited",
        )
        check(
            "multiplicity_control",
            request.multiplicity_control,
            "multiplicity_controlled",
            "multiplicity_uncontrolled",
        )

        summary = claim.statistical_summary
        lcb = None if summary is None else summary.lower_confidence_bound
        lcb_passed = lcb is not None and lcb > request.business_lcb_threshold
        check(
            "positive_business_lcb",
            lcb_passed,
            "lower_confidence_bound_above_business_threshold",
            "lower_confidence_bound_not_above_business_threshold",
        )

        # Core adversarial checks.
        no_harking = not request.segment_discovery_on_evaluation_data and not (
            request.training_or_discovery_dataset_ref is not None
            and request.evaluation_dataset_ref is not None
            and request.training_or_discovery_dataset_ref == request.evaluation_dataset_ref
        )
        check("no_harking", no_harking, "no_harking_detected", "harking_detected")
        multiplicity_ok = request.multiplicity_control or request.number_of_segments_tested == 1
        check(
            "multiplicity_adjusted_for_segments",
            multiplicity_ok,
            "multiplicity_adjusted_for_segments",
            "multiplicity_uncontrolled_across_segments",
        )
        exposure_ok = request.exposure_matches_assignment or request.compliance_iv_path_documented
        check(
            "exposure_assignment_consistency",
            exposure_ok,
            "exposure_matches_assignment_or_compliance_iv_path_documented",
            "exposure_assignment_mismatch_requires_compliance_iv_path",
        )
        interference_ok = not request.interference_risk_high or request.interference_modeled or _population_cap_is_tiny(request)
        check(
            "interference_control",
            interference_ok,
            "interference_modeled_or_scope_capped",
            "interference_unmodeled_denied",
        )

        if request.seldonian_safety_check_passed is False:
            check("seldonian_safety_check", False, "seldonian_safety_check_passed", "seldonian_safety_check_failed")
            seldonian_status = "failed"
        elif request.seldonian_safety_check_passed is True:
            check("seldonian_safety_check", True, "seldonian_safety_check_passed", "seldonian_safety_check_failed")
            seldonian_status = "passed"
        else:
            reasons.append("seldonian_safety_adapter_not_evaluated")
            seldonian_status = "not_evaluated"

        independent_l3 = _reviewer_is_independent(claim_owner=claim.producer.owner, claim_producer=claim.producer.name, reviewer=request.reviewer)
        check("reviewer_independent", independent_l3, "reviewer_independent", "reviewer_not_independent")

        if requested == EvidenceTier.L4:
            l4_independent = _reviewer_is_independent(
                claim_owner=claim.producer.owner,
                claim_producer=claim.producer.name,
                reviewer=request.independent_reviewer,
            ) and request.independent_reviewer != request.reviewer
            check("l4_independent_review", l4_independent, "l4_independent_review_passed", "l4_independent_review_missing")
            check("legal_compliance_review", request.legal_compliance_review, "legal_compliance_review_passed", "legal_compliance_review_missing")
            check("model_risk_review", request.model_risk_review, "model_risk_review_passed", "model_risk_review_missing")
            check("audit_documentation", request.audit_documentation, "audit_documentation_present", "audit_documentation_missing")
        else:
            l4_independent = False

        hard_fail_reasons = {
            "experimental_design_required",
            "classifier_candidate_below_l3",
            "srm_failed",
            "assignment_log_missing",
            "instrumentation_not_audited",
            "multiplicity_uncontrolled",
            "lower_confidence_bound_not_above_business_threshold",
            "harking_detected",
            "multiplicity_uncontrolled_across_segments",
            "exposure_assignment_mismatch_requires_compliance_iv_path",
            "interference_unmodeled_denied",
            "seldonian_safety_check_failed",
            "reviewer_not_independent",
            "l4_independent_review_missing",
            "legal_compliance_review_missing",
            "model_risk_review_missing",
            "audit_documentation_missing",
        }
        failed_reasons = set(reasons) & hard_fail_reasons

        if failed_reasons:
            certified = False
            candidate = EvidenceTier.L2 if "exposure_assignment_mismatch_requires_compliance_iv_path" in failed_reasons else EvidenceTier.L1
            status = "rejected"
        else:
            certified = True
            candidate = EvidenceTier.L4 if requested == EvidenceTier.L4 else EvidenceTier.L3
            status = "scope_narrowed" if scope_narrowed else "certified"
            reasons.append(f"{str(candidate).lower()}_certified")
            if scope_narrowed:
                reasons.append("certified_scope_narrowed_not_global")

        result = ExperimentCertificationResult(
            schema_version="1.0",
            claim_id=request.claim_id,
            requested_tier=requested,
            candidate_tier=candidate,
            certified=certified,
            status=status,
            effective_scope=effective_scope,
            scope_narrowed=scope_narrowed,
            missing_requirements=list(dict.fromkeys(missing)),
            reasons=list(dict.fromkeys(reasons)),
            checklist=checklist,
            lower_confidence_bound=lcb,
            business_lcb_threshold=request.business_lcb_threshold,
            srm_passed=request.srm_passed,
            multiplicity_controlled=request.multiplicity_control and multiplicity_ok,
            instrumentation_audited=request.instrumentation_audited,
            independent_review_passed=independent_l3 and (requested != EvidenceTier.L4 or l4_independent),
            legal_compliance_passed=requested != EvidenceTier.L4 or request.legal_compliance_review,
            model_risk_review_passed=requested != EvidenceTier.L4 or request.model_risk_review,
            audit_documentation_present=requested != EvidenceTier.L4 or request.audit_documentation,
            seldonian_safety_adapter_status=seldonian_status,
            deterministic=True,
            certified_at=now,
        )
        updated = record.model_copy(update={"certification": result})
        self.evidence_registry.save(updated)
        self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=AuditEventType.CERTIFICATION_ASSESSED,
                aggregate_id=request.claim_id,
                occurred_at=now,
                actor=Actor(type="service", id="certification_service", roles=["evidence_governance"]),
                payload_hash=sha256_text(canonical_json(result)),
                metadata={
                    "claim_id": request.claim_id,
                    "requested_tier": str(requested),
                    "candidate_tier": str(result.candidate_tier),
                    "certified": result.certified,
                    "status": result.status,
                },
            )
        )
        return result


def _population_cap_is_tiny(request: ExperimentCertificationRequest) -> bool:
    return request.max_certified_population_pct is not None and request.max_certified_population_pct <= 1.0


def _intersect_scope(claim_scope: EvidenceScope, target: EvidenceScope) -> EvidenceScope:
    segments = [item for item in target.segments if item in claim_scope.segments] or claim_scope.segments
    regions = [item for item in target.regions if item in claim_scope.regions] or claim_scope.regions
    channels = [item for item in target.channels if item in claim_scope.channels] or claim_scope.channels
    horizon_days = min(claim_scope.horizon_days, target.horizon_days)
    return EvidenceScope(segments=segments, regions=regions, channels=channels, horizon_days=horizon_days)


def _reviewer_is_independent(*, claim_owner: str, claim_producer: str, reviewer: str | None) -> bool:
    if reviewer is None:
        return False
    normalized = reviewer.strip().lower()
    return normalized not in {claim_owner.lower(), claim_producer.lower(), ""}


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("certification timestamp must be timezone-aware")
    return value.astimezone(UTC)
