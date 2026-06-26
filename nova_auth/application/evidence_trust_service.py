from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4
import re

from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.ports import (
    DataQualityPort,
    EvidenceRegistryPort,
    LedgerPort,
    LineagePort,
    SemanticLayerPort,
    WarrantRegistryPort,
)
from nova_auth.domain.enums import AuditEventType, EvidenceClaimStatus, EvidenceTier
from nova_auth.domain.models import (
    Actor,
    AuditEvent,
    EvidenceClaim,
    EvidenceRegistryRecord,
    EvidenceTrustAssessment,
    WarrantDriftAssessment,
    canonical_json,
)
from nova_auth.domain.services import tier_rank


class EvidenceTrustError(RuntimeError):
    """Trust assessment rejected because the claim cannot be resolved safely."""


class WarrantDriftError(RuntimeError):
    """Warrant drift assessment requested for an unknown warrant or claim."""


@dataclass(frozen=True)
class EvidenceTrustService:
    """Connect semantic/quality/lineage trust to the evidence registry.

    This service deliberately does not classify business truth. It resolves versioned semantic
    refs, quality reports, and lineage events, then caps the maximum tier conservatively when
    trust primitives are absent, stale, forged, or incomplete.
    """

    evidence_registry: EvidenceRegistryPort
    ledger: LedgerPort
    semantic_layer: SemanticLayerPort
    quality_adapter: DataQualityPort
    lineage_adapter: LineagePort
    warrant_registry: WarrantRegistryPort | None = None

    def assess_claim(self, claim_id: str, *, assessed_at: datetime | None = None) -> EvidenceTrustAssessment:
        now = _utc(assessed_at)
        record = self.evidence_registry.get(claim_id)
        if record is None:
            raise EvidenceTrustError("claim_not_found")
        assessment = self._assess_claim(record.claim, now=now)
        updated = self._apply_assessment(record, assessment)
        event = self._event(
            event_type=AuditEventType.EVIDENCE_TRUST_ASSESSED,
            aggregate_id=claim_id,
            payload_hash=sha256_text(canonical_json(assessment)),
            occurred_at=now,
            actor_id="evidence_trust_service",
            metadata={
                "tier_ceiling": str(assessment.tier_ceiling) if assessment.tier_ceiling else "none",
                "semantic_refs_valid": assessment.semantic_refs_valid,
                "quality_refs_valid": assessment.quality_refs_valid,
                "lineage_refs_valid": assessment.lineage_refs_valid,
                "reasons": ",".join(assessment.reasons),
            },
        )
        appended = self.ledger.append(event)
        self.evidence_registry.save(
            updated.model_copy(update={"ledger_event_ids": [*updated.ledger_event_ids, appended.event_id]})
        )
        return assessment

    def assess_warrant_drift(
        self,
        warrant_id: str,
        *,
        assessed_at: datetime | None = None,
    ) -> WarrantDriftAssessment:
        now = _utc(assessed_at)
        if self.warrant_registry is None:
            raise WarrantDriftError("warrant_registry_not_configured")
        warrant = self.warrant_registry.get(warrant_id)
        if warrant is None:
            raise WarrantDriftError("warrant_not_found")
        record = self.evidence_registry.get(warrant.claim_id)
        if record is None:
            raise WarrantDriftError("claim_not_found")
        current = self._assess_claim(record.claim, now=now)
        semantic_drift = _changed_refs(warrant.semantic_manifest_hashes, current.semantic_manifest_hashes)
        quality_drift = _changed_refs(warrant.quality_report_hashes, current.quality_report_hashes)
        lineage_drift = _changed_refs(warrant.lineage_event_hashes, current.lineage_event_hashes)
        reasons: list[str] = []
        if not warrant.semantic_manifest_hashes:
            reasons.append("warrant_missing_semantic_manifest_hashes")
        if semantic_drift:
            reasons.append("semantic_manifest_hash_changed_after_warrant_issuance")
        if quality_drift:
            reasons.append("quality_report_hash_changed_after_warrant_issuance")
        if lineage_drift:
            reasons.append("lineage_event_hash_changed_after_warrant_issuance")
        if current.tier_ceiling is not None and tier_rank(current.tier_ceiling) < tier_rank(warrant.tier):
            reasons.append("current_trust_ceiling_below_warrant_tier")
        if not reasons:
            reasons.append("no_trust_drift_detected")
        result = WarrantDriftAssessment(
            schema_version="1.0",
            warrant_id=warrant.warrant_id,
            claim_id=warrant.claim_id,
            review_required=any(reason != "no_trust_drift_detected" for reason in reasons),
            semantic_drift_refs=semantic_drift,
            quality_drift_refs=quality_drift,
            lineage_drift_refs=lineage_drift,
            reasons=list(dict.fromkeys(reasons)),
            assessed_at=now,
        )
        self.ledger.append(
            self._event(
                event_type=AuditEventType.WARRANT_DRIFT_ASSESSED,
                aggregate_id=warrant.warrant_id,
                payload_hash=sha256_text(canonical_json(result)),
                occurred_at=now,
                actor_id="evidence_trust_service",
                metadata={"review_required": result.review_required, "reasons": ",".join(result.reasons)},
            )
        )
        return result

    def _assess_claim(self, claim: EvidenceClaim, *, now: datetime) -> EvidenceTrustAssessment:
        reasons: list[str] = []
        semantic_hashes: dict[str, str] = {}
        quality_hashes: dict[str, str] = {}
        lineage_hashes: dict[str, str] = {}
        hard_quarantine = False
        tier_ceiling: EvidenceTier | None = None

        if _claim_uses_synthetic_evidence(claim) and not claim.data_context.synthetic:
            reasons.append("synthetic_evidence_declared_non_synthetic")
            hard_quarantine = True
            tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)

        semantic_valid = bool(claim.semantic_refs)
        declared_metric_names: set[str] = set()
        if not claim.semantic_refs:
            reasons.append("missing_semantic_refs")
            tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
        for ref in claim.semantic_refs:
            metric_name, version = parse_semantic_ref(ref)
            definition = self.semantic_layer.get_metric(ref)
            expected_hash = self.semantic_layer.expected_manifest_hash(ref)
            if definition is None:
                semantic_valid = False
                if "fake" in ref.lower() or "forged" in ref.lower():
                    reasons.append("fake_semantic_ref")
                    hard_quarantine = True
                elif metric_name is not None and self.semantic_layer.current_ref_for_metric(metric_name) is not None:
                    reasons.append("semantic_metric_version_mismatch")
                    tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
                else:
                    reasons.append("semantic_ref_unresolved")
                    tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
                continue
            declared_metric_names.add(definition.metric_name)
            semantic_hashes[strip_expected_manifest_hash(ref)] = definition.manifest_hash
            if expected_hash is not None and expected_hash != definition.manifest_hash:
                semantic_valid = False
                reasons.append("semantic_manifest_hash_mismatch")
                tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
        if declared_metric_names and not set(claim.metrics).issubset(declared_metric_names):
            semantic_valid = False
            reasons.append("claim_metrics_not_fully_declared_in_semantic_layer")
            tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
        if semantic_valid and declared_metric_names:
            reasons.append("semantic_refs_resolved")

        quality_valid = bool(claim.quality_refs)
        if not claim.quality_refs:
            reasons.append("missing_quality_refs")
            tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
        for ref in claim.quality_refs:
            report = self.quality_adapter.get_report(ref, now=now)
            if report is None:
                quality_valid = False
                reasons.append("quality_ref_unresolved")
                tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
                continue
            quality_hashes[ref] = report.report_hash
            if not report.signature_valid:
                quality_valid = False
                reasons.append("forged_quality_report")
                hard_quarantine = True
            elif report.artifact_ref is not None and report.artifact_ref not in claim.artifact_refs:
                quality_valid = False
                reasons.append("quality_report_artifact_mismatch")
                tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
            elif _requires_bound_quality_report(ref) and not report.metric_refs:
                quality_valid = False
                reasons.append("quality_report_metric_refs_missing")
                tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
            elif report.metric_refs and not set(claim.metrics).issubset(
                _metric_names_from_refs(report.metric_refs)
            ):
                quality_valid = False
                reasons.append("quality_report_metric_mismatch")
                tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
            elif report.status == "failed":
                quality_valid = False
                reasons.append("quality_report_failed")
                tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
            elif report.status == "stale" or (report.valid_until is not None and report.valid_until <= now):
                quality_valid = False
                reasons.append("quality_report_stale")
                tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L1)
        if quality_valid:
            reasons.append("quality_reports_passed")

        lineage_valid = bool(claim.lineage_refs)
        if not claim.lineage_refs:
            lineage_valid = False
            reasons.append("missing_lineage_refs")
            tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
            if any(ref.startswith(("csv://", "file://", "external://")) for ref in claim.artifact_refs):
                reasons.append("external_artifact_without_lineage")
        for ref in claim.lineage_refs:
            graph = self.lineage_adapter.resolve_lineage(ref)
            if graph is None:
                lineage_valid = False
                if "fake" in ref.lower() or "forged" in ref.lower():
                    reasons.append("fake_lineage_ref")
                    hard_quarantine = True
                else:
                    reasons.append("lineage_ref_unresolved")
                    tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
                continue
            lineage_hashes[ref] = graph.event_hash
            if not graph.complete:
                lineage_valid = False
                reasons.append("lineage_incomplete")
                tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L1)
            elif _lineage_artifacts_mismatch_claim(graph.artifact_refs, claim.artifact_refs):
                lineage_valid = False
                reasons.append("lineage_artifact_mismatch")
                tier_ceiling = _lower_ceiling(tier_ceiling, EvidenceTier.L0)
        if lineage_valid:
            reasons.append("lineage_resolved_complete")

        if hard_quarantine:
            tier_ceiling = EvidenceTier.L0
        if semantic_valid and quality_valid and lineage_valid and tier_ceiling is None:
            reasons.append("trust_primitives_passed_l1_plus")

        return EvidenceTrustAssessment(
            schema_version="1.0",
            claim_id=claim.claim_id,
            semantic_refs_valid=semantic_valid,
            quality_refs_valid=quality_valid,
            lineage_refs_valid=lineage_valid,
            semantic_manifest_hashes=semantic_hashes,
            quality_report_hashes=quality_hashes,
            lineage_event_hashes=lineage_hashes,
            tier_ceiling=tier_ceiling,
            reasons=list(dict.fromkeys(reasons)),
            deterministic=True,
            assessed_at=now,
        )

    def _apply_assessment(
        self,
        record: EvidenceRegistryRecord,
        assessment: EvidenceTrustAssessment,
    ) -> EvidenceRegistryRecord:
        reasons = list(dict.fromkeys([*record.status_reasons, *assessment.reasons]))
        status = record.status
        if {
            "fake_semantic_ref",
            "forged_quality_report",
            "synthetic_evidence_declared_non_synthetic",
        }.intersection(assessment.reasons):
            status = EvidenceClaimStatus.REJECTED
        elif "fake_lineage_ref" in assessment.reasons:
            status = EvidenceClaimStatus.QUARANTINED
        tier_ceiling = _lower_ceiling(record.tier_ceiling, assessment.tier_ceiling)
        return record.model_copy(
            update={
                "status": status,
                "status_reasons": reasons,
                "tier_ceiling": tier_ceiling,
                "trust_assessment": assessment,
            }
        )

    def _event(
        self,
        *,
        event_type: AuditEventType,
        aggregate_id: str,
        payload_hash: str,
        occurred_at: datetime,
        actor_id: str,
        metadata: dict[str, object],
    ) -> AuditEvent:
        return AuditEvent(
            schema_version="1.0",
            event_id=f"evt_{uuid4().hex}",
            event_type=event_type,
            aggregate_id=aggregate_id,
            occurred_at=occurred_at,
            actor=Actor(type="service", id=actor_id, roles=["trust_validator"]),
            payload_hash=payload_hash,
            metadata=metadata,
        )


def _changed_refs(original: dict[str, str], current: dict[str, str]) -> list[str]:
    changed: list[str] = []
    for ref, original_hash in original.items():
        if current.get(ref) != original_hash:
            changed.append(ref)
    return changed


def _lower_ceiling(a: EvidenceTier | None, b: EvidenceTier | None) -> EvidenceTier | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if tier_rank(a) <= tier_rank(b) else b


def _claim_uses_synthetic_evidence(claim: EvidenceClaim) -> bool:
    refs = [*claim.artifact_refs, *claim.quality_refs, *claim.lineage_refs]
    return any(_is_synthetic_ref(ref) for ref in refs)


def _is_synthetic_ref(ref: str) -> bool:
    return ref.startswith("synthetic://") or "://synthetic/" in ref


def _metric_names_from_refs(refs: list[str]) -> set[str]:
    names: set[str] = set()
    for ref in refs:
        metric_name, _version = parse_semantic_ref(ref)
        if metric_name is not None:
            names.add(metric_name)
    return names


def _requires_bound_quality_report(ref: str) -> bool:
    return ref.startswith("gx://")


def _lineage_artifacts_mismatch_claim(
    lineage_artifact_refs: list[str],
    claim_artifact_refs: list[str],
) -> bool:
    concrete_refs = {
        ref
        for ref in lineage_artifact_refs
        if ref and not ref.endswith("/output_missing")
    }
    if not concrete_refs:
        return False
    return concrete_refs.isdisjoint(claim_artifact_refs)


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("trust assessment timestamp must be timezone-aware")
    return value.astimezone(UTC)


_SEMANTIC_REF_RE = re.compile(r"^(?:metric|semantic)://(?P<metric>[A-Za-z0-9_.:-]+)@(?P<version>v[0-9]+)(?:#manifest_sha256:(?P<hash>[a-fA-F0-9]{64}))?$")


def parse_semantic_ref(ref: str) -> tuple[str | None, str | None]:
    match = _SEMANTIC_REF_RE.fullmatch(ref.strip())
    if match is None:
        return None, None
    return match.group("metric"), match.group("version")


def strip_expected_manifest_hash(ref: str) -> str:
    return ref.split("#manifest_sha256:", 1)[0]
