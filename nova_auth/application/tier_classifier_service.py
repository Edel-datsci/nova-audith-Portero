from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.ports import EvidenceRegistryPort, LedgerPort
from nova_auth.domain.enums import AuditEventType, EvidenceClaimStatus
from nova_auth.domain.models import Actor, AuditEvent, TierClassificationRequest, TierClassificationResult, canonical_json
from nova_auth.domain.services import TierClassificationPolicyError, classify_evidence_claim, has_fake_quality_ref


class ClaimNotFoundError(RuntimeError):
    """Classification requested for an unknown claim."""


@dataclass(frozen=True)
class TierClassifierService:
    registry: EvidenceRegistryPort
    ledger: LedgerPort

    def classify(
        self,
        claim_id: str,
        *,
        request: TierClassificationRequest | None = None,
        classified_at: datetime | None = None,
    ) -> TierClassificationResult:
        now = _utc(classified_at)
        record = self.registry.get(claim_id)
        if record is None:
            raise ClaimNotFoundError("claim_not_found")

        try:
            result = classify_evidence_claim(
                record.claim,
                request=request,
                tier_ceiling=record.tier_ceiling,
                status_reasons=record.status_reasons,
                classified_at=now,
            )
        except TierClassificationPolicyError as exc:
            event = self._event(
                event_type=AuditEventType.EVIDENCE_CLAIM_CLASSIFICATION_REJECTED,
                aggregate_id=claim_id,
                payload_hash=record.content_hash,
                occurred_at=now,
                metadata={"reason": str(exc)},
            )
            self.ledger.append(event)
            raise

        status_reasons = list(record.status_reasons)
        status = EvidenceClaimStatus.REVIEW_REQUIRED if result.required_review else EvidenceClaimStatus.CLASSIFIED
        if record.status in {EvidenceClaimStatus.QUARANTINED, EvidenceClaimStatus.REJECTED}:
            status = record.status
        if has_fake_quality_ref(record.claim):
            status = EvidenceClaimStatus.QUARANTINED
            if "fake_quality_ref" not in status_reasons:
                status_reasons.append("fake_quality_ref")

        event = self._event(
            event_type=AuditEventType.EVIDENCE_CLAIM_CLASSIFIED,
            aggregate_id=claim_id,
            payload_hash=sha256_text(canonical_json(result)),
            occurred_at=now,
            metadata={"candidate_tier": result.candidate_tier, "missing": ",".join(result.missing_requirements)},
        )
        updated = record.model_copy(
            update={
                "status": status,
                "status_reasons": status_reasons,
                "classification": result,
                "ledger_event_ids": [*record.ledger_event_ids, event.event_id],
            }
        )
        self.registry.save(updated)
        self.ledger.append(event)
        return result

    def _event(
        self,
        *,
        event_type: AuditEventType,
        aggregate_id: str,
        payload_hash: str,
        occurred_at: datetime,
        metadata: dict[str, str],
    ) -> AuditEvent:
        return AuditEvent(
            schema_version="1.0",
            event_id=f"evt_{uuid4().hex}",
            event_type=event_type,
            aggregate_id=aggregate_id,
            occurred_at=occurred_at,
            actor=Actor(type="service", id="tier_classifier_service", roles=["classifier"]),
            payload_hash=payload_hash,
            metadata=metadata,
        )


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("classified_at must be timezone-aware")
    return value.astimezone(UTC)
