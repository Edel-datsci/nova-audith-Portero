from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from nova_auth.adapters.persistence.repositories import InMemoryLedger, sha256_text
from nova_auth.domain.enums import AuditEventType
from nova_auth.domain.models import (
    Actor,
    AuditEvent,
    AuthorizationReplayRequest,
    AuthorizationReplayResult,
    LedgerCorrectionRequest,
    LedgerExport,
    LedgerIntegrityReport,
    LedgerRecord,
    ManualOverrideRequest,
    ManualOverrideResult,
    canonical_json,
)


class LedgerError(RuntimeError):
    """Ledger operation rejected by append-only governance policy."""


@dataclass
class LedgerService:
    """Audit facade over the append-only ledger.

    The ledger itself is storage; this service implements audit workflows: export,
    integrity verification, correction-by-compensation, authorization replay, and
    manual override recording/rejection. No method mutates prior events.
    """

    ledger: InMemoryLedger

    def list_events(self) -> list[AuditEvent]:
        return self.ledger.list()

    def records(self) -> list[LedgerRecord]:
        return self.ledger.records()

    def export(self, *, exported_at: datetime | None = None) -> LedgerExport:
        return self.ledger.export(exported_at=exported_at)

    def verify_integrity(self, *, verified_at: datetime | None = None) -> LedgerIntegrityReport:
        return self.ledger.verify_integrity(verified_at=verified_at)

    def append_correction(
        self,
        request: LedgerCorrectionRequest,
        *,
        corrected_at: datetime | None = None,
    ) -> LedgerRecord:
        now = _utc(corrected_at)
        target = self.ledger.get_event(request.target_event_id)
        if target is None:
            raise LedgerError("target_event_not_found")
        correction_hash = sha256_text(
            json.dumps(request.correction_payload, sort_keys=True, separators=(",", ":"), default=str)
        )
        event = AuditEvent(
            schema_version="1.0",
            event_id=f"evt_{uuid4().hex}",
            event_type=AuditEventType.LEDGER_CORRECTION_APPLIED,
            aggregate_id=request.target_event_id,
            occurred_at=now,
            actor=request.corrected_by,
            payload_hash=correction_hash,
            metadata={
                "target_event_id": request.target_event_id,
                "target_event_hash": target.payload_hash,
                "reason": request.reason,
                "correction_payload_hash": correction_hash,
                "compensating_event": True,
            },
        )
        appended = self.ledger.append(event)
        return self._record_for_event_id(appended.event_id)

    def replay_authorization_decision(
        self,
        decision_id: str,
        request: AuthorizationReplayRequest | None = None,
        *,
        replayed_at: datetime | None = None,
    ) -> AuthorizationReplayResult:
        now = _utc(replayed_at)
        integrity = self.ledger.verify_integrity(verified_at=now)
        event = self.ledger.find_event(
            aggregate_id=decision_id,
            event_type=AuditEventType.AUTHORIZATION_DECIDED.value,
        )
        if event is None:
            return AuthorizationReplayResult(
                schema_version="1.0",
                decision_id=decision_id,
                found=False,
                reproduced=False,
                integrity_valid=integrity.valid,
                reasons=["authorization_decision_event_not_found"],
                replayed_at=now,
            )

        expected_hash: str | None = None
        reasons = ["authorization_decision_event_found"]
        expected_decision = request.expected_decision if request else None
        if expected_decision is not None:
            expected_hash = sha256_text(canonical_json(expected_decision))
            if expected_hash == event.payload_hash:
                reasons.append("decision_payload_hash_reproduced")
            else:
                reasons.append("decision_payload_hash_mismatch")
        else:
            reasons.append("hash_only_replay_no_expected_decision_supplied")

        policy_input_hash = _metadata_hash(event, "policy_input_hash")
        policy_result_hash = _metadata_hash(event, "policy_result_hash")
        if policy_input_hash is not None and policy_result_hash is not None:
            reasons.append("policy_hashes_present")
        else:
            reasons.append("policy_hashes_missing")
        if integrity.valid:
            reasons.append("ledger_integrity_valid")
        else:
            reasons.append("ledger_integrity_invalid")

        reproduced = bool(
            integrity.valid
            and event is not None
            and (
                (expected_decision is not None and expected_hash == event.payload_hash)
                or (expected_decision is None and policy_input_hash is not None and policy_result_hash is not None)
            )
        )
        return AuthorizationReplayResult(
            schema_version="1.0",
            decision_id=decision_id,
            found=True,
            reproduced=reproduced,
            integrity_valid=integrity.valid,
            original_payload_hash=event.payload_hash,
            expected_payload_hash=expected_hash,
            policy_input_hash=policy_input_hash,
            policy_result_hash=policy_result_hash,
            reasons=list(dict.fromkeys(reasons)),
            replayed_at=now,
        )

    def request_manual_override(
        self,
        request: ManualOverrideRequest,
        *,
        evaluated_at: datetime | None = None,
    ) -> ManualOverrideResult:
        now = _utc(evaluated_at)
        reasons: list[str] = []
        if request.reason is None or not request.reason.strip():
            reasons.append("manual_override_reason_required")
        if request.expires_at is None:
            reasons.append("manual_override_expiry_required")
        elif request.expires_at <= now:
            reasons.append("manual_override_expiry_must_be_future")
        if not request.dual_approval:
            reasons.append("manual_override_dual_approval_required")

        accepted = not reasons
        event_type = AuditEventType.MANUAL_OVERRIDE_ACCEPTED if accepted else AuditEventType.MANUAL_OVERRIDE_REJECTED
        payload = request.model_dump(mode="json", exclude_none=True)
        payload_hash = sha256_text(json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str))
        event = self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=event_type,
                aggregate_id=request.target_decision_id,
                occurred_at=now,
                actor=request.requested_by,
                payload_hash=payload_hash,
                metadata={
                    "target_decision_id": request.target_decision_id,
                    "action_id": request.action_id,
                    "accepted": accepted,
                    "reasons": ",".join(reasons or ["manual_override_accepted"]),
                },
            )
        )
        return ManualOverrideResult(
            schema_version="1.0",
            accepted=accepted,
            event_id=event.event_id,
            target_decision_id=request.target_decision_id,
            reasons=reasons or ["manual_override_accepted"],
            evaluated_at=now,
        )

    def _record_for_event_id(self, event_id: str) -> LedgerRecord:
        for record in self.ledger.records():
            if record.event.event_id == event_id:
                return record
        raise LedgerError("appended_event_not_found")


def _metadata_hash(event: AuditEvent, key: str) -> str | None:
    value = event.metadata.get(key)
    if isinstance(value, str) and value.startswith("sha256:"):
        return value
    return None


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("ledger service timestamp must be timezone-aware")
    return value.astimezone(UTC)
