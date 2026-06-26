from __future__ import annotations

import json
from datetime import UTC, datetime

from sqlalchemy import delete, desc, select
from sqlalchemy.orm import Session, sessionmaker

from nova_auth.adapters.persistence.json_codec import model_from_json, model_to_json
from nova_auth.adapters.persistence.orm_models import (
    ActionTypeRow,
    AuditEventRow,
    AuthorizationDecisionRow,
    DomainModeConfigRow,
    EvidenceClaimRow,
    LedgerPayloadRow,
    ProbeRecommendationRow,
    WarrantRevocationRow,
    WarrantRow,
)
from nova_auth.adapters.persistence.repositories import compute_ledger_event_hash, redact_metadata, sha256_text
from nova_auth.domain.models import (
    ActionTypeRecord,
    AuditEvent,
    AuthorizationDecision,
    DomainModeConfig,
    EvidenceRegistryRecord,
    LedgerExport,
    LedgerIntegrityReport,
    LedgerRecord,
    ProbeRecommendationResult,
    WarrantToken,
)


class SqlAlchemyEvidenceRegistry:
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def get(self, claim_id: str) -> EvidenceRegistryRecord | None:
        with self._session_factory() as session:
            row = session.scalar(select(EvidenceClaimRow).where(EvidenceClaimRow.claim_id == claim_id))
            return _record_from_row(EvidenceRegistryRecord, row)

    def save(self, record: EvidenceRegistryRecord) -> EvidenceRegistryRecord:
        payload = model_to_json(record)
        with self._session_factory.begin() as session:
            row = session.scalar(select(EvidenceClaimRow).where(EvidenceClaimRow.claim_id == record.claim_id))
            if row is None:
                row = EvidenceClaimRow(
                    claim_id=record.claim_id,
                    status=str(record.status),
                    content_hash=record.content_hash,
                    received_at=record.received_at,
                    payload=payload,
                )
                session.add(row)
            else:
                row.status = str(record.status)
                row.content_hash = record.content_hash
                row.received_at = record.received_at
                row.payload = payload
        return record

    def list(self) -> list[EvidenceRegistryRecord]:
        with self._session_factory() as session:
            rows = session.scalars(select(EvidenceClaimRow).order_by(EvidenceClaimRow.received_at)).all()
            return [_record_from_row(EvidenceRegistryRecord, row) for row in rows if row is not None]


class SqlAlchemyWarrantRegistry:
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def get(self, warrant_id: str) -> WarrantToken | None:
        with self._session_factory() as session:
            row = session.scalar(select(WarrantRow).where(WarrantRow.warrant_id == warrant_id))
            return _record_from_row(WarrantToken, row)

    def save(self, warrant: WarrantToken) -> WarrantToken:
        payload = model_to_json(warrant)
        with self._session_factory.begin() as session:
            row = session.scalar(select(WarrantRow).where(WarrantRow.warrant_id == warrant.warrant_id))
            if row is None:
                row = WarrantRow(
                    warrant_id=warrant.warrant_id,
                    claim_id=warrant.claim_id,
                    tier=str(warrant.tier),
                    issuer=warrant.issuer,
                    valid_from=warrant.valid_from,
                    valid_until=warrant.valid_until,
                    revoked=bool(warrant.revoked),
                    payload=payload,
                )
                session.add(row)
            else:
                row.claim_id = warrant.claim_id
                row.tier = str(warrant.tier)
                row.issuer = warrant.issuer
                row.valid_from = warrant.valid_from
                row.valid_until = warrant.valid_until
                row.revoked = bool(warrant.revoked)
                row.payload = payload
        return warrant

    def list(self) -> list[WarrantToken]:
        with self._session_factory() as session:
            rows = session.scalars(select(WarrantRow).order_by(WarrantRow.valid_from)).all()
            return [_record_from_row(WarrantToken, row) for row in rows if row is not None]

    def revoke(self, warrant_id: str) -> None:
        with self._session_factory.begin() as session:
            row = session.scalar(select(WarrantRow).where(WarrantRow.warrant_id == warrant_id))
            if row is not None:
                row.revoked = True
                payload = dict(row.payload)
                payload["revoked"] = True
                row.payload = payload
            revocation = session.scalar(
                select(WarrantRevocationRow).where(WarrantRevocationRow.warrant_id == warrant_id)
            )
            if revocation is None:
                session.add(WarrantRevocationRow(warrant_id=warrant_id, revoked_at=datetime.now(UTC)))

    def is_revoked(self, warrant_id: str) -> bool:
        with self._session_factory() as session:
            row = session.scalar(select(WarrantRevocationRow).where(WarrantRevocationRow.warrant_id == warrant_id))
            if row is not None:
                return True
            warrant = session.scalar(select(WarrantRow).where(WarrantRow.warrant_id == warrant_id))
            return bool(warrant.revoked) if warrant is not None else False


class SqlAlchemyActionRegistry:
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def get(self, action_type: str) -> ActionTypeRecord | None:
        with self._session_factory() as session:
            row = session.scalar(select(ActionTypeRow).where(ActionTypeRow.action_type == action_type))
            return _record_from_row(ActionTypeRecord, row)

    def save(self, record: ActionTypeRecord) -> ActionTypeRecord:
        payload = model_to_json(record)
        registration = record.registration
        with self._session_factory.begin() as session:
            row = session.scalar(
                select(ActionTypeRow).where(ActionTypeRow.action_type == registration.action_type)
            )
            if row is None:
                row = ActionTypeRow(
                    action_type=registration.action_type,
                    domain=registration.domain,
                    content_hash=record.content_hash,
                    registered_at=record.registered_at,
                    payload=payload,
                )
                session.add(row)
            else:
                row.domain = registration.domain
                row.content_hash = record.content_hash
                row.registered_at = record.registered_at
                row.payload = payload
        return record

    def list(self) -> list[ActionTypeRecord]:
        with self._session_factory() as session:
            rows = session.scalars(select(ActionTypeRow).order_by(ActionTypeRow.action_type)).all()
            return [_record_from_row(ActionTypeRecord, row) for row in rows if row is not None]


class SqlAlchemyDomainModeConfigRepository:
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def get(self, domain: str) -> DomainModeConfig | None:
        with self._session_factory() as session:
            row = session.scalar(select(DomainModeConfigRow).where(DomainModeConfigRow.domain == domain))
            return _record_from_row(DomainModeConfig, row)

    def save(self, config: DomainModeConfig) -> DomainModeConfig:
        payload = model_to_json(config)
        with self._session_factory.begin() as session:
            row = session.scalar(select(DomainModeConfigRow).where(DomainModeConfigRow.domain == config.domain))
            if row is None:
                row = DomainModeConfigRow(
                    domain=config.domain,
                    mode=str(config.mode),
                    version=config.version,
                    updated_at=config.updated_at,
                    payload=payload,
                )
                session.add(row)
            else:
                row.mode = str(config.mode)
                row.version = config.version
                row.updated_at = config.updated_at
                row.payload = payload
        return config

    def list(self) -> list[DomainModeConfig]:
        with self._session_factory() as session:
            rows = session.scalars(select(DomainModeConfigRow).order_by(DomainModeConfigRow.domain)).all()
            return [_record_from_row(DomainModeConfig, row) for row in rows if row is not None]


class SqlAlchemyLedger:
    max_inline_metadata_bytes = 2048

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def append(self, event: AuditEvent) -> AuditEvent:
        with self._session_factory.begin() as session:
            sanitized_event, redacted, stored_payload_ref, stored_payload = self._sanitize_event(event)
            tail = session.scalar(
                select(AuditEventRow).order_by(desc(AuditEventRow.sequence)).limit(1).with_for_update()
            )
            sequence = 1 if tail is None else tail.sequence + 1
            previous_hash = None if tail is None else tail.event_hash
            event_hash = compute_ledger_event_hash(
                sequence=sequence,
                previous_event_hash=previous_hash,
                event=sanitized_event,
            )
            session.add(
                AuditEventRow(
                    sequence=sequence,
                    event_id=sanitized_event.event_id,
                    event_type=str(sanitized_event.event_type),
                    aggregate_id=sanitized_event.aggregate_id,
                    previous_event_hash=previous_hash,
                    event_hash=event_hash,
                    redacted=redacted,
                    stored_payload_ref=stored_payload_ref,
                    recorded_at=sanitized_event.occurred_at,
                    payload=model_to_json(
                        LedgerRecord(
                            schema_version="1.0",
                            sequence=sequence,
                            event=sanitized_event,
                            previous_event_hash=previous_hash,
                            event_hash=event_hash,
                            redacted=redacted,
                            stored_payload_ref=stored_payload_ref,
                            recorded_at=sanitized_event.occurred_at,
                        )
                    ),
                )
            )
            if stored_payload_ref is not None:
                metadata_json = json.dumps(
                    stored_payload or {},
                    sort_keys=True,
                    separators=(",", ":"),
                    default=str,
                )
                session.add(
                    LedgerPayloadRow(
                        payload_ref=stored_payload_ref,
                        payload_hash=sha256_text(metadata_json),
                        payload=stored_payload or {},
                        stored_at=sanitized_event.occurred_at,
                    )
                )
        return sanitized_event

    def list(self) -> list[AuditEvent]:
        return [record.event for record in self.records()]

    def records(self) -> list[LedgerRecord]:
        with self._session_factory() as session:
            rows = session.scalars(select(AuditEventRow).order_by(AuditEventRow.sequence)).all()
            return [_record_from_row(LedgerRecord, row) for row in rows if row is not None]

    def restore_records(self, records: list[LedgerRecord]) -> None:
        with self._session_factory.begin() as session:
            session.execute(delete(LedgerPayloadRow))
            session.execute(delete(AuditEventRow))
            for record in records:
                session.add(
                    AuditEventRow(
                        sequence=record.sequence,
                        event_id=record.event.event_id,
                        event_type=str(record.event.event_type),
                        aggregate_id=record.event.aggregate_id,
                        previous_event_hash=record.previous_event_hash,
                        event_hash=record.event_hash,
                        redacted=record.redacted,
                        stored_payload_ref=record.stored_payload_ref,
                        recorded_at=record.recorded_at,
                        payload=model_to_json(record),
                    )
                )

    def export(self, *, exported_at: datetime | None = None) -> LedgerExport:
        records = self.records()
        now = _utc(exported_at)
        return LedgerExport(
            schema_version="1.0",
            exported_at=now,
            event_count=len(records),
            last_event_hash=records[-1].event_hash if records else None,
            records=records,
        )

    def verify_integrity(self, *, verified_at: datetime | None = None) -> LedgerIntegrityReport:
        records = self.records()
        failures: list[str] = []
        expected_previous: str | None = None
        expected_sequence = 1
        for record in records:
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
        return LedgerIntegrityReport(
            schema_version="1.0",
            valid=not failures,
            event_count=len(records),
            max_sequence_issued=max((record.sequence for record in records), default=0),
            last_event_hash=records[-1].event_hash if records else None,
            failures=list(dict.fromkeys(failures)),
            verified_at=_utc(verified_at),
        )

    def get_event(self, event_id: str) -> AuditEvent | None:
        with self._session_factory() as session:
            row = session.scalar(select(AuditEventRow).where(AuditEventRow.event_id == event_id))
            record = _record_from_row(LedgerRecord, row)
            return None if record is None else record.event

    def find_event(self, *, aggregate_id: str, event_type: str | None = None) -> AuditEvent | None:
        statement = select(AuditEventRow).where(AuditEventRow.aggregate_id == aggregate_id)
        if event_type is not None:
            statement = statement.where(AuditEventRow.event_type == event_type)
        statement = statement.order_by(desc(AuditEventRow.sequence))
        with self._session_factory() as session:
            row = session.scalar(statement)
            record = _record_from_row(LedgerRecord, row)
            return None if record is None else record.event

    def _sanitize_event(self, event: AuditEvent) -> tuple[AuditEvent, bool, str | None, dict[str, object] | None]:
        metadata, redacted = redact_metadata(event.metadata)
        metadata_json = json.dumps(metadata, sort_keys=True, separators=(",", ":"), default=str)
        stored_payload_ref: str | None = None
        stored_payload: dict[str, object] | None = None
        payload_ref = event.payload_ref
        if len(metadata_json.encode("utf-8")) > self.max_inline_metadata_bytes:
            stored_payload_ref = f"ledger://payload/{event.event_id}"
            payload_ref = stored_payload_ref
            stored_payload = metadata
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
            stored_payload,
        )


class SqlAlchemyAuthorizationDecisionRepository:
    """Durable query repository for authorization decisions.

    The PDP still records every decision in the append-only ledger. This repository gives
    Postgres deployments a normalized decision table for operational lookup/reporting.
    """

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def save(self, decision: AuthorizationDecision) -> AuthorizationDecision:
        payload = model_to_json(decision)
        with self._session_factory.begin() as session:
            row = session.scalar(
                select(AuthorizationDecisionRow).where(
                    AuthorizationDecisionRow.decision_id == decision.decision_id
                )
            )
            if row is None:
                row = AuthorizationDecisionRow(
                    decision_id=decision.decision_id,
                    action_id=decision.action_id,
                    decision=str(decision.decision),
                    evaluated_at=decision.evaluated_at,
                    payload=payload,
                )
                session.add(row)
            else:
                row.action_id = decision.action_id
                row.decision = str(decision.decision)
                row.evaluated_at = decision.evaluated_at
                row.payload = payload
        return decision

    def get(self, decision_id: str) -> AuthorizationDecision | None:
        with self._session_factory() as session:
            row = session.scalar(
                select(AuthorizationDecisionRow).where(
                    AuthorizationDecisionRow.decision_id == decision_id
                )
            )
            return _record_from_row(AuthorizationDecision, row)

    def list(self) -> list[AuthorizationDecision]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(AuthorizationDecisionRow).order_by(AuthorizationDecisionRow.evaluated_at)
            ).all()
            return [_record_from_row(AuthorizationDecision, row) for row in rows if row is not None]


class SqlAlchemyProbeRecommendationRepository:
    """Durable repository for probe recommendations generated after blocked decisions."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def save(self, recommendation: ProbeRecommendationResult) -> ProbeRecommendationResult:
        payload = model_to_json(recommendation)
        with self._session_factory.begin() as session:
            row = session.scalar(
                select(ProbeRecommendationRow).where(
                    ProbeRecommendationRow.source_decision_id == recommendation.source_decision_id,
                    ProbeRecommendationRow.action_id == recommendation.action_id,
                    ProbeRecommendationRow.generated_at == recommendation.generated_at,
                )
            )
            if row is None:
                row = ProbeRecommendationRow(
                    source_decision_id=recommendation.source_decision_id,
                    action_id=recommendation.action_id,
                    status=recommendation.status,
                    generated_at=recommendation.generated_at,
                    payload=payload,
                )
                session.add(row)
            else:
                row.status = recommendation.status
                row.payload = payload
        return recommendation

    def list_for_decision(self, decision_id: str) -> list[ProbeRecommendationResult]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(ProbeRecommendationRow)
                .where(ProbeRecommendationRow.source_decision_id == decision_id)
                .order_by(ProbeRecommendationRow.generated_at)
            ).all()
            return [_record_from_row(ProbeRecommendationResult, row) for row in rows if row is not None]

    def list(self) -> list[ProbeRecommendationResult]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(ProbeRecommendationRow).order_by(ProbeRecommendationRow.generated_at)
            ).all()
            return [_record_from_row(ProbeRecommendationResult, row) for row in rows if row is not None]


def _record_from_row(model_type: type[object], row: object | None):
    if row is None:
        return None
    payload = getattr(row, "payload")
    return model_from_json(model_type, payload)  # type: ignore[arg-type]


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("database timestamp must be timezone-aware")
    return value.astimezone(UTC)
