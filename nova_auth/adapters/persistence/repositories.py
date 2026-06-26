from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from threading import RLock

from nova_auth.domain.models import (
    ActionTypeRecord,
    AuditEvent,
    DomainModeConfig,
    EvidenceRegistryRecord,
    LedgerExport,
    LedgerIntegrityReport,
    LedgerRecord,
    WarrantToken,
)


class InMemoryEvidenceRegistry:
    """Deterministic test/dev registry.

    Production persistence is intentionally behind this adapter boundary; this keeps
    HTTP and domain behavior testable without requiring a live Postgres container.
    """

    def __init__(self) -> None:
        self._records: dict[str, EvidenceRegistryRecord] = {}
        self._lock = RLock()

    def get(self, claim_id: str) -> EvidenceRegistryRecord | None:
        with self._lock:
            return self._records.get(claim_id)

    def save(self, record: EvidenceRegistryRecord) -> EvidenceRegistryRecord:
        with self._lock:
            self._records[record.claim_id] = record
            return record

    def list(self) -> list[EvidenceRegistryRecord]:
        with self._lock:
            return sorted(self._records.values(), key=lambda record: record.received_at)


class InMemoryLedger:
    """Verifiable append-only in-memory ledger for tests and local demo.

    Existing services still call ``append(AuditEvent)`` and ``list()``. This ledger wraps
    every event in a ``LedgerRecord`` with a hash chain, redacts sensitive metadata, and
    exposes export/integrity helpers used by the audit API and replay tool.
    """

    max_inline_metadata_bytes = 2048
    _PII_KEYS = {
        "email",
        "e_mail",
        "phone",
        "ssn",
        "dni",
        "nif",
        "customer_name",
        "customer_id",
        "person_id",
        "password",
        "secret",
        "token",
        "api_key",
    }
    _EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

    def __init__(self) -> None:
        self._records: list[LedgerRecord] = []
        self._payload_store: dict[str, dict[str, object]] = {}
        self._max_sequence_issued = 0
        self._lock = RLock()

    def append(self, event: AuditEvent) -> AuditEvent:
        with self._lock:
            sanitized_event, redacted, stored_payload_ref = self._sanitize_event(event)
            previous_hash = self._records[-1].event_hash if self._records else None
            sequence = self._max_sequence_issued + 1
            event_hash = compute_ledger_event_hash(
                sequence=sequence,
                previous_event_hash=previous_hash,
                event=sanitized_event,
            )
            record = LedgerRecord(
                schema_version="1.0",
                sequence=sequence,
                event=sanitized_event,
                previous_event_hash=previous_hash,
                event_hash=event_hash,
                redacted=redacted,
                stored_payload_ref=stored_payload_ref,
                recorded_at=sanitized_event.occurred_at,
            )
            self._records.append(record)
            self._max_sequence_issued = sequence
            return sanitized_event

    def list(self) -> list[AuditEvent]:
        with self._lock:
            return [record.event for record in self._records]

    def records(self) -> list[LedgerRecord]:
        with self._lock:
            return [record.model_copy(deep=True) for record in self._records]

    def restore_records(self, records: list[LedgerRecord]) -> None:
        """Replace in-memory records from a verified backup snapshot.

        Production storage should restore from immutable backups instead. This hook keeps
        backup/restore behavior testable without a live database.
        """
        with self._lock:
            self._records = list(records)
            self._max_sequence_issued = max((record.sequence for record in records), default=0)

    def export(self, *, exported_at: datetime | None = None) -> LedgerExport:
        with self._lock:
            records = [record.model_copy(deep=True) for record in self._records]
            now = _utc(exported_at)
            return LedgerExport(
                schema_version="1.0",
                exported_at=now,
                event_count=len(records),
                last_event_hash=records[-1].event_hash if records else None,
                records=records,
            )

    def verify_integrity(self, *, verified_at: datetime | None = None) -> LedgerIntegrityReport:
        with self._lock:
            failures: list[str] = []
            if len(self._records) != self._max_sequence_issued:
                failures.append("event_count_mismatch_possible_deletion")
            expected_previous: str | None = None
            expected_sequence = 1
            for record in self._records:
                if record.sequence != expected_sequence:
                    failures.append(f"sequence_gap_at_{expected_sequence}")
                    expected_sequence = record.sequence
                if record.previous_event_hash != expected_previous:
                    failures.append(f"previous_hash_mismatch_seq_{record.sequence}")
                expected_hash = compute_ledger_event_hash(
                    sequence=record.sequence,
                    previous_event_hash=record.previous_event_hash,
                    event=record.event,
                )
                if record.event_hash != expected_hash:
                    failures.append(f"event_hash_mismatch_seq_{record.sequence}")
                expected_previous = record.event_hash
                expected_sequence += 1
            now = _utc(verified_at)
            return LedgerIntegrityReport(
                schema_version="1.0",
                valid=not failures,
                event_count=len(self._records),
                max_sequence_issued=self._max_sequence_issued,
                last_event_hash=self._records[-1].event_hash if self._records else None,
                failures=list(dict.fromkeys(failures)),
                verified_at=now,
            )

    def get_event(self, event_id: str) -> AuditEvent | None:
        with self._lock:
            for record in self._records:
                if record.event.event_id == event_id:
                    return record.event
            return None

    def find_event(self, *, aggregate_id: str, event_type: str | None = None) -> AuditEvent | None:
        with self._lock:
            for record in reversed(self._records):
                if record.event.aggregate_id != aggregate_id:
                    continue
                if event_type is not None and str(record.event.event_type) != event_type:
                    continue
                return record.event
            return None

    def unsafe_delete_event_for_test(self, event_id: str) -> None:
        """Adversarial test hook: simulate storage deletion/tamper outside the API."""
        with self._lock:
            self._records = [record for record in self._records if record.event.event_id != event_id]

    def unsafe_tamper_event_metadata_for_test(self, event_id: str, key: str, value: object) -> None:
        """Adversarial test hook: mutate stored event content without recomputing hash."""
        with self._lock:
            for record in self._records:
                if record.event.event_id == event_id:
                    record.event.metadata[key] = value  # type: ignore[assignment]
                    return
            raise KeyError(event_id)

    def _sanitize_event(self, event: AuditEvent) -> tuple[AuditEvent, bool, str | None]:
        metadata, redacted = redact_metadata(event.metadata)
        metadata_json = json.dumps(metadata, sort_keys=True, separators=(",", ":"), default=str)
        stored_payload_ref: str | None = None
        payload_ref = event.payload_ref
        if len(metadata_json.encode("utf-8")) > self.max_inline_metadata_bytes:
            stored_payload_ref = f"ledger://payload/{event.event_id}"
            payload_ref = stored_payload_ref
            self._payload_store[stored_payload_ref] = metadata
            metadata = {
                "payload_stored_as_ref": True,
                "payload_metadata_hash": sha256_text(metadata_json),
                "payload_metadata_bytes": len(metadata_json.encode("utf-8")),
            }
        return (
            event.model_copy(
                update={
                    "occurred_at": _utc(event.occurred_at),
                    "payload_ref": payload_ref,
                    "metadata": metadata,
                }
            ),
            redacted,
            stored_payload_ref,
        )


def redact_metadata(metadata: dict[str, object]) -> tuple[dict[str, object], bool]:
    sanitized: dict[str, object] = {}
    redacted = False
    for key, value in metadata.items():
        lowered = key.lower()
        should_redact = any(token in lowered for token in InMemoryLedger._PII_KEYS)
        if isinstance(value, str) and InMemoryLedger._EMAIL_RE.search(value):
            should_redact = True
        if should_redact:
            sanitized[key] = "[REDACTED]"
            redacted = True
        else:
            sanitized[key] = value
    if redacted:
        sanitized["metadata_redacted"] = True
    return sanitized, redacted


def compute_ledger_event_hash(*, sequence: int, previous_event_hash: str | None, event: AuditEvent) -> str:
    payload = {
        "sequence": sequence,
        "previous_event_hash": previous_event_hash,
        "event": event.model_dump(mode="json", exclude_none=True),
    }
    return sha256_text(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str))


def sha256_text(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("ledger timestamp must be timezone-aware")
    return value.astimezone(UTC)


class InMemoryWarrantRegistry:
    """Append-friendly warrant registry plus external revocation list for MVP tests."""

    def __init__(self) -> None:
        self._warrants: dict[str, WarrantToken] = {}
        self._revoked: set[str] = set()
        self._lock = RLock()

    def get(self, warrant_id: str) -> WarrantToken | None:
        with self._lock:
            return self._warrants.get(warrant_id)

    def save(self, warrant: WarrantToken) -> WarrantToken:
        with self._lock:
            self._warrants[warrant.warrant_id] = warrant
            return warrant

    def list(self) -> list[WarrantToken]:
        with self._lock:
            return sorted(self._warrants.values(), key=lambda warrant: warrant.valid_from)

    def revoke(self, warrant_id: str) -> None:
        with self._lock:
            self._revoked.add(warrant_id)

    def is_revoked(self, warrant_id: str) -> bool:
        with self._lock:
            return warrant_id in self._revoked



class InMemoryActionRegistry:
    """Action type catalog for dev/tests; production persistence stays behind ActionRegistryPort."""

    def __init__(self) -> None:
        self._records: dict[str, ActionTypeRecord] = {}
        self._lock = RLock()

    def get(self, action_type: str) -> ActionTypeRecord | None:
        with self._lock:
            return self._records.get(action_type)

    def save(self, record: ActionTypeRecord) -> ActionTypeRecord:
        with self._lock:
            self._records[record.registration.action_type] = record
            return record

    def list(self) -> list[ActionTypeRecord]:
        with self._lock:
            return sorted(self._records.values(), key=lambda record: record.registration.action_type)


class InMemoryDomainModeConfigRepository:
    """Versioned domain enforcement-mode configuration for dev/tests."""

    def __init__(self) -> None:
        self._configs: dict[str, DomainModeConfig] = {}
        self._lock = RLock()

    def get(self, domain: str) -> DomainModeConfig | None:
        with self._lock:
            return self._configs.get(domain)

    def save(self, config: DomainModeConfig) -> DomainModeConfig:
        with self._lock:
            self._configs[config.domain] = config
            return config

    def list(self) -> list[DomainModeConfig]:
        with self._lock:
            return sorted(self._configs.values(), key=lambda config: config.domain)
