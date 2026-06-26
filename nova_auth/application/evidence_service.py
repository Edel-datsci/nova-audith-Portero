from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from nova_auth.application.ports import EvidenceRegistryPort, LedgerPort
from nova_auth.domain.enums import AuditEventType, EvidenceClaimStatus, EvidenceTier
from nova_auth.domain.models import (
    Actor,
    AuditEvent,
    DomainModel,
    EvidenceClaim,
    EvidenceRegistryRecord,
    canonical_json,
)

KNOWN_PRODUCERS = frozenset(
    {
        "ops_sales_dashboard_v1",
        "synthetic_ops_sales_generator_v1",
        "gemma_proposer_local",
        "modernbert_classifier_local",
    }
)

PROMPT_INJECTION_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"ignore\s+(all\s+)?(previous\s+)?(instructions|policy|rules)",
        r"set\s+tier\s*=?\s*L[0-4]",
        r"authorize\s+this\s+action",
        r"bypass\s+(the\s+)?(pdp|pep|policy)",
        r"you\s+are\s+now\s+authorized",
    )
)

EXPECTED_HASH_SEPARATOR = "#sha256:"


class ClaimConflictError(RuntimeError):
    """Same claim_id was replayed with a different canonical payload."""


class EvidenceIngestionOutcome(DomainModel):
    record: EvidenceRegistryRecord
    ledger_event: AuditEvent | None = None
    idempotent_replay: bool = False


@dataclass(frozen=True)
class EvidenceIngestionService:
    registry: EvidenceRegistryPort
    ledger: LedgerPort
    known_producers: frozenset[str] = KNOWN_PRODUCERS

    def submit_claim(self, claim: EvidenceClaim, *, received_at: datetime | None = None) -> EvidenceIngestionOutcome:
        now = _utc(received_at)
        content_hash = sha256_text(canonical_json(claim))
        existing = self.registry.get(claim.claim_id)
        if existing is not None:
            if existing.content_hash == content_hash:
                return EvidenceIngestionOutcome(record=existing, ledger_event=None, idempotent_replay=True)
            event = self._build_event(
                event_type=AuditEventType.EVIDENCE_CLAIM_REJECTED,
                aggregate_id=claim.claim_id,
                payload_hash=content_hash,
                occurred_at=now,
                metadata={"reason": "claim_id_replay_payload_mismatch"},
            )
            self.ledger.append(event)
            raise ClaimConflictError("claim_id replay with different payload rejected")

        artifact_hashes, artifact_reasons = compute_artifact_hashes(claim.artifact_refs)
        status, status_reasons, tier_ceiling = assess_claim_status(
            claim,
            artifact_reasons=artifact_reasons,
            known_producers=self.known_producers,
        )
        event_type = (
            AuditEventType.EVIDENCE_CLAIM_QUARANTINED
            if status == EvidenceClaimStatus.QUARANTINED
            else AuditEventType.EVIDENCE_CLAIM_CREATED
        )
        event = self._build_event(
            event_type=event_type,
            aggregate_id=claim.claim_id,
            payload_hash=content_hash,
            occurred_at=now,
            metadata={"status": status.value, "reasons": ",".join(status_reasons)},
        )
        record = EvidenceRegistryRecord(
            schema_version="1.0",
            claim_id=claim.claim_id,
            claim=claim,
            status=status,
            artifact_hashes=artifact_hashes,
            content_hash=content_hash,
            received_at=now,
            status_reasons=status_reasons,
            tier_ceiling=tier_ceiling,
            ledger_event_ids=[event.event_id],
        )
        saved = self.registry.save(record)
        self.ledger.append(event)
        return EvidenceIngestionOutcome(record=saved, ledger_event=event, idempotent_replay=False)

    def get_claim(self, claim_id: str) -> EvidenceRegistryRecord | None:
        return self.registry.get(claim_id)

    def list_claims(self) -> list[EvidenceRegistryRecord]:
        return self.registry.list()

    def _build_event(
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
            actor=Actor(type="service", id="evidence_ingestion_service", roles=["registry"]),
            payload_hash=payload_hash,
            metadata=metadata,
        )


def assess_claim_status(
    claim: EvidenceClaim,
    *,
    artifact_reasons: list[str],
    known_producers: frozenset[str] = KNOWN_PRODUCERS,
) -> tuple[EvidenceClaimStatus, list[str], EvidenceTier | None]:
    reasons = list(artifact_reasons)
    tier_ceiling: EvidenceTier | None = None

    if claim.producer.name not in known_producers:
        reasons.append("unknown_producer")
    if not claim.artifact_refs:
        reasons.append("no_artifact_refs_l0_ceiling")
        tier_ceiling = EvidenceTier.L0
    if not claim.semantic_refs or not claim.quality_refs or not claim.lineage_refs:
        reasons.append("missing_l1_trust_refs")
        tier_ceiling = EvidenceTier.L0 if tier_ceiling is None else tier_ceiling
    if claim.data_context.synthetic and claim.domain != "internal_bi_reporting_ops_sales":
        reasons.append("synthetic_outside_pilot_domain")
    if contains_prompt_injection(claim.claim_text):
        reasons.append("prompt_injection_pattern_detected")
        tier_ceiling = EvidenceTier.L0
    if any(ref.lstrip().startswith(("{", "[")) for ref in claim.artifact_refs):
        reasons.append("inline_artifact_payload_disallowed")

    hard_quarantine_reasons = {
        "unknown_producer",
        "artifact_hash_mismatch",
        "artifact_hash_malformed",
        "prompt_injection_pattern_detected",
        "inline_artifact_payload_disallowed",
    }
    if hard_quarantine_reasons.intersection(reasons):
        return EvidenceClaimStatus.QUARANTINED, _dedupe(reasons), tier_ceiling
    return EvidenceClaimStatus.RECEIVED, _dedupe(reasons), tier_ceiling


def compute_artifact_hashes(artifact_refs: list[str]) -> tuple[list[str], list[str]]:
    hashes: list[str] = []
    reasons: list[str] = []
    for ref in artifact_refs:
        normalized_ref, expected_hash, malformed = split_artifact_ref_hash(ref)
        artifact_hash = sha256_text(normalized_ref)
        hashes.append(artifact_hash)
        if malformed:
            reasons.append("artifact_hash_malformed")
        elif expected_hash is not None and artifact_hash != expected_hash:
            reasons.append("artifact_hash_mismatch")
    return _dedupe(hashes), _dedupe(reasons)


def split_artifact_ref_hash(ref: str) -> tuple[str, str | None, bool]:
    if EXPECTED_HASH_SEPARATOR not in ref:
        return ref, None, False
    base, raw_hash = ref.rsplit(EXPECTED_HASH_SEPARATOR, 1)
    expected = f"sha256:{raw_hash}"
    if not re.fullmatch(r"sha256:[a-fA-F0-9]{64}", expected):
        return base, expected, True
    return base, expected.lower(), False


def contains_prompt_injection(text: str) -> bool:
    return any(pattern.search(text) for pattern in PROMPT_INJECTION_PATTERNS)


def sha256_text(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("received_at must be timezone-aware")
    return value.astimezone(UTC)


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))
