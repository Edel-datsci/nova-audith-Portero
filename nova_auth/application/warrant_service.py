from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import uuid4

from nova_auth.adapters.signing.signer import LocalEd25519Signer
from nova_auth.adapters.signing.verifier import LocalEd25519Verifier
from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.ports import EvidenceRegistryPort, LedgerPort, WarrantRegistryPort
from nova_auth.domain.enums import AuditEventType, EvidenceClaimStatus, EvidenceTier
from nova_auth.domain.models import (
    Actor,
    AuditEvent,
    EvidenceScope,
    WarrantIssueRequest,
    WarrantRevocationRequest,
    WarrantToken,
    WarrantVerificationResult,
    canonical_json,
)
from nova_auth.domain.services import tier_rank

DEFAULT_ISSUER_ALLOWLIST: dict[str, frozenset[EvidenceTier]] = {
    "bi_governance_issuer": frozenset({EvidenceTier.L1, EvidenceTier.L2}),
    "synthetic_experimentation_issuer": frozenset({EvidenceTier.L1, EvidenceTier.L2, EvidenceTier.L3}),
    "independent_model_risk_issuer": frozenset({EvidenceTier.L1, EvidenceTier.L2, EvidenceTier.L3, EvidenceTier.L4}),
}

MAX_VALIDITY_DAYS: dict[EvidenceTier, int] = {
    EvidenceTier.L1: 30,
    EvidenceTier.L2: 14,
    EvidenceTier.L3: 30,
    EvidenceTier.L4: 90,
}
_ACTION_CLASS_RANK: dict[str, int] = {"A0": 0, "A1": 1, "A2": 2, "A3": 3, "A4": 4, "A5": 5}


class WarrantIssueError(RuntimeError):
    """Warrant issuance rejected by deterministic governance policy."""


class WarrantNotFoundError(RuntimeError):
    """Requested warrant does not exist."""


class WarrantSignerPort(Protocol):
    def sign(self, warrant: WarrantToken) -> WarrantToken: ...


class WarrantVerifierPort(Protocol):
    def verify(self, warrant: WarrantToken) -> bool: ...


@dataclass(frozen=True)
class WarrantIssuerService:
    evidence_registry: EvidenceRegistryPort
    warrant_registry: WarrantRegistryPort
    ledger: LedgerPort
    signer: WarrantSignerPort = field(default_factory=LocalEd25519Signer)
    verifier: WarrantVerifierPort = field(default_factory=LocalEd25519Verifier)
    issuer_allowlist: dict[str, frozenset[EvidenceTier]] = field(default_factory=lambda: DEFAULT_ISSUER_ALLOWLIST)

    def issue(self, request: WarrantIssueRequest, *, issued_at: datetime | None = None) -> WarrantToken:
        now = _utc(issued_at)
        valid_from = _utc(request.valid_from) if request.valid_from is not None else now
        valid_until = _utc(request.valid_until)
        record = self.evidence_registry.get(request.claim_id)
        if record is None:
            raise WarrantIssueError("claim_not_found")
        if record.status in {EvidenceClaimStatus.QUARANTINED, EvidenceClaimStatus.REJECTED}:
            raise WarrantIssueError("claim_not_issuable")
        if record.classification is None:
            raise WarrantIssueError("claim_not_classified")
        if not record.artifact_hashes:
            raise WarrantIssueError("warrant_requires_evidence_artifact_hashes")

        candidate_tier = EvidenceTier(str(record.classification.candidate_tier))
        tier = EvidenceTier(str(request.requested_tier)) if request.requested_tier is not None else candidate_tier
        if tier == EvidenceTier.L0:
            raise WarrantIssueError("l0_cannot_issue_action_warrant")
        if tier_rank(tier) > tier_rank(candidate_tier):
            raise WarrantIssueError("requested_tier_exceeds_classification")
        if _requires_file_backed_trust_assessment(record.claim, tier) and record.trust_assessment is None:
            raise WarrantIssueError("trust_assessment_required_for_l1_plus")
        if record.trust_assessment is not None:
            trust = record.trust_assessment
            if trust.tier_ceiling is not None and tier_rank(tier) > tier_rank(trust.tier_ceiling):
                raise WarrantIssueError("trust_tier_ceiling_below_requested_tier")
            if not (trust.semantic_refs_valid and trust.quality_refs_valid and trust.lineage_refs_valid):
                raise WarrantIssueError("trust_primitives_not_all_valid")
        if not self.issuer_is_authorized(request.issuer, tier):
            raise WarrantIssueError("issuer_not_authorized_for_tier")
        if valid_until <= now:
            raise WarrantIssueError("valid_until_must_be_in_future")
        if valid_until <= valid_from:
            raise WarrantIssueError("valid_until_must_be_after_valid_from")
        if valid_until - valid_from > timedelta(days=MAX_VALIDITY_DAYS[tier]):
            raise WarrantIssueError("valid_until_too_far_for_tier")
        if not _warrant_scope_within_evidence_scope(record.classification.effective_scope, request.scope):
            raise WarrantIssueError("warrant_scope_exceeds_classified_evidence_scope")
        if _requires_caps_for_a3_plus(request) and (
            request.caps.max_population_pct is None or request.caps.max_budget is None
        ):
            raise WarrantIssueError("cap_missing_for_a3_plus")
        if record.classification.required_review and request.reviewer is None:
            raise WarrantIssueError("required_review_missing")
        if tier_rank(tier) >= tier_rank(EvidenceTier.L3) and not _reviewer_is_independent(record.claim, request.reviewer):
            raise WarrantIssueError("reviewer_not_independent")
        if tier_rank(tier) >= tier_rank(EvidenceTier.L3):
            certification = record.certification
            if certification is None:
                raise WarrantIssueError("certification_required_for_l3_l4")
            if not certification.certified:
                raise WarrantIssueError("claim_not_certified_for_requested_tier")
            if tier_rank(certification.candidate_tier) < tier_rank(tier):
                raise WarrantIssueError("certification_tier_below_requested_tier")
            if tier == EvidenceTier.L4 and EvidenceTier(str(certification.requested_tier)) != EvidenceTier.L4:
                raise WarrantIssueError("l4_requires_l4_certification")
            if not _warrant_scope_within_evidence_scope(certification.effective_scope, request.scope):
                raise WarrantIssueError("warrant_scope_exceeds_certified_scope")

        constraints = list(request.policy_constraints)
        synthetic_evidence = _claim_uses_synthetic_evidence(record.claim)
        if synthetic_evidence and "synthetic_sandbox_only" not in constraints:
            constraints.append("synthetic_sandbox_only")
        trust = record.trust_assessment
        semantic_manifest_hashes = trust.semantic_manifest_hashes if trust is not None else {}
        quality_report_hashes = trust.quality_report_hashes if trust is not None else {}
        lineage_event_hashes = trust.lineage_event_hashes if trust is not None else {}
        if trust is not None and "trust_hashes_bound" not in constraints:
            constraints.append("trust_hashes_bound")

        unsigned = WarrantToken(
            schema_version="1.0",
            warrant_id=f"wrn_{uuid4().hex}",
            claim_id=request.claim_id,
            tier=tier,
            issuer=request.issuer,
            reviewer=request.reviewer,
            scope=request.scope,
            caps=request.caps,
            allowed_action_classes=request.allowed_action_classes,
            valid_from=valid_from,
            valid_until=valid_until,
            kill_switch=request.kill_switch,
            evidence_artifact_hashes=record.artifact_hashes,
            policy_constraints=list(dict.fromkeys(constraints)),
            signature="unsigned",
            revoked=False,
            synthetic_evidence=synthetic_evidence,
            semantic_manifest_hashes=semantic_manifest_hashes,
            quality_report_hashes=quality_report_hashes,
            lineage_event_hashes=lineage_event_hashes,
        )
        signed = self.signer.sign(unsigned)
        self.warrant_registry.save(signed)
        self.ledger.append(
            self._event(
                event_type=AuditEventType.WARRANT_ISSUED,
                aggregate_id=signed.warrant_id,
                payload_hash=sha256_text(canonical_json(signed)),
                occurred_at=now,
                actor_id="warrant_issuer_service",
                metadata={"issuer": signed.issuer, "tier": str(signed.tier), "claim_id": signed.claim_id},
            )
        )
        return signed

    def get(self, warrant_id: str) -> WarrantToken | None:
        return self.warrant_registry.get(warrant_id)

    def list(self) -> list[WarrantToken]:
        return self.warrant_registry.list()

    def verify(self, warrant: WarrantToken, *, verified_at: datetime | None = None) -> WarrantVerificationResult:
        now = _utc(verified_at)
        signature_valid = self.verifier.verify(warrant)
        revoked = bool(warrant.revoked) or self.warrant_registry.is_revoked(warrant.warrant_id)
        expired = warrant.valid_until <= now
        issuer_authorized = self.issuer_is_authorized(warrant.issuer, EvidenceTier(str(warrant.tier)))
        reasons: list[str] = []
        if signature_valid:
            reasons.append("signature_valid")
        else:
            reasons.append("invalid_signature")
        if revoked:
            reasons.append("revoked")
        if expired:
            reasons.append("expired")
        if issuer_authorized:
            reasons.append("issuer_authorized")
        else:
            reasons.append("issuer_not_authorized_for_tier")
        valid = signature_valid and not revoked and not expired and issuer_authorized
        if valid:
            reasons.append("verification_passed")
        return WarrantVerificationResult(
            schema_version="1.0",
            warrant_id=warrant.warrant_id,
            valid=valid,
            signature_valid=signature_valid,
            revoked=revoked,
            expired=expired,
            issuer_authorized=issuer_authorized,
            reasons=list(dict.fromkeys(reasons)),
            verified_at=now,
        )

    def verify_by_id(self, warrant_id: str, *, verified_at: datetime | None = None) -> WarrantVerificationResult:
        warrant = self.get(warrant_id)
        if warrant is None:
            raise WarrantNotFoundError("warrant_not_found")
        return self.verify(warrant, verified_at=verified_at)

    def revoke(
        self,
        warrant_id: str,
        request: WarrantRevocationRequest,
        *, revoked_at: datetime | None = None,
    ) -> WarrantVerificationResult:
        now = _utc(revoked_at)
        warrant = self.get(warrant_id)
        if warrant is None:
            raise WarrantNotFoundError("warrant_not_found")
        self.warrant_registry.revoke(warrant_id)
        self.ledger.append(
            self._event(
                event_type=AuditEventType.WARRANT_REVOKED,
                aggregate_id=warrant_id,
                payload_hash=sha256_text(canonical_json(warrant)),
                occurred_at=now,
                actor_id=request.revoked_by,
                metadata={"reason": request.reason},
            )
        )
        return self.verify(warrant, verified_at=now)

    def issuer_is_authorized(self, issuer: str, tier: EvidenceTier) -> bool:
        return tier in self.issuer_allowlist.get(issuer, frozenset())

    def _event(
        self,
        *,
        event_type: AuditEventType,
        aggregate_id: str,
        payload_hash: str,
        occurred_at: datetime,
        actor_id: str,
        metadata: dict[str, str],
    ) -> AuditEvent:
        return AuditEvent(
            schema_version="1.0",
            event_id=f"evt_{uuid4().hex}",
            event_type=event_type,
            aggregate_id=aggregate_id,
            occurred_at=occurred_at,
            actor=Actor(type="service", id=actor_id, roles=["warrant_issuer"]),
            payload_hash=payload_hash,
            metadata=metadata,
        )


def _requires_caps_for_a3_plus(request: WarrantIssueRequest) -> bool:
    return any(_ACTION_CLASS_RANK[str(action_class)] >= _ACTION_CLASS_RANK["A3"] for action_class in request.allowed_action_classes)


def _requires_file_backed_trust_assessment(claim: object, tier: EvidenceTier) -> bool:
    if tier_rank(tier) < tier_rank(EvidenceTier.L1):
        return False
    refs = [
        *getattr(claim, "semantic_refs", ()),
        *getattr(claim, "quality_refs", ()),
        *getattr(claim, "lineage_refs", ()),
    ]
    return any(str(ref).startswith(("semantic://", "gx://", "openlineage://")) for ref in refs)


def _claim_uses_synthetic_evidence(claim: object) -> bool:
    data_context = getattr(claim, "data_context", None)
    if bool(getattr(data_context, "synthetic", False)):
        return True
    refs = [
        *getattr(claim, "artifact_refs", ()),
        *getattr(claim, "quality_refs", ()),
        *getattr(claim, "lineage_refs", ()),
    ]
    return any(str(ref).startswith("synthetic://") or "://synthetic/" in str(ref) for ref in refs)


def _warrant_scope_within_evidence_scope(evidence_scope: EvidenceScope, warrant_scope: object) -> bool:
    # WarrantScope extends EvidenceScope with valid_action_types; compare only evidence support axes.
    return (
        set(warrant_scope.segments).issubset(evidence_scope.segments)
        and set(warrant_scope.regions).issubset(evidence_scope.regions)
        and set(warrant_scope.channels).issubset(evidence_scope.channels)
        and warrant_scope.horizon_days <= evidence_scope.horizon_days
    )


def _reviewer_is_independent(claim: object, reviewer: str | None) -> bool:
    if reviewer is None:
        return False
    normalized = reviewer.strip().lower()
    return normalized not in {claim.producer.name.lower(), claim.producer.owner.lower()}


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("warrant timestamp must be timezone-aware")
    return value.astimezone(UTC)
