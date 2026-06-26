from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from typing import Any

from nova_auth.domain.enums import AuditEventType
from nova_auth.domain.models import AuditEvent, LedgerRecord

REQUIRED_SECURITY_EVENT_KEYS = (
    "timestamp",
    "level",
    "event_type",
    "decision",
    "action_id",
    "warrant_id",
    "policy_bundle_id",
    "policy_input_hash",
    "actor_id_hash",
    "reasons",
    "pii_redacted",
)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\+?\d[\d .()_-]{7,}\d")
_ASSIGNED_SECRET_RE = re.compile(
    r"\b(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[A-Za-z0-9_\-/+=.]{8,}",
    re.IGNORECASE,
)
_BEARER_TOKEN_RE = re.compile(r"\bBearer\s+[A-Za-z0-9_\-\.=]{12,}\b", re.IGNORECASE)
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:sk-|ghp_|github_pat_|xox[baprs]-|xapp-)[A-Za-z0-9_\-]{12,}\b",
    re.IGNORECASE,
)
_SENSITIVE_KEYS = (
    "email",
    "phone",
    "ssn",
    "dni",
    "nif",
    "password",
    "secret",
    "token",
    "api_key",
)


def format_security_event(record_or_event: LedgerRecord | AuditEvent) -> dict[str, Any]:
    """Convert a ledger event into the stable SIEM JSON contract.

    The output deliberately excludes raw actor identifiers and arbitrary metadata.
    Security analytics can join on hashes, event ids and governed action ids.
    """

    if isinstance(record_or_event, LedgerRecord):
        record = record_or_event
        event = record.event
        sequence = record.sequence
        event_hash = record.event_hash
        redacted = record.redacted
    else:
        record = None
        event = record_or_event
        sequence = None
        event_hash = None
        redacted = False

    metadata = event.metadata
    reasons = _extract_reasons(metadata)
    decision = _metadata_string(metadata, "decision")
    if decision is None and _is_fail_closed_event(event, reasons):
        decision = "DENY"

    security_event: dict[str, Any] = {
        "schema_version": "1.0",
        "timestamp": event.occurred_at.isoformat(),
        "level": _level_for_event(event, reasons),
        "event_type": str(event.event_type),
        "event_id": event.event_id,
        "aggregate_id": event.aggregate_id,
        "sequence": sequence,
        "event_hash": event_hash,
        "decision": decision or "n/a",
        "action_id": _metadata_string(metadata, "action_id"),
        "warrant_id": _metadata_string(metadata, "warrant_id"),
        "policy_bundle_id": _metadata_string(metadata, "policy_bundle_id"),
        "policy_input_hash": _metadata_string(metadata, "policy_input_hash"),
        "actor_type": str(event.actor.type),
        "actor_id_hash": hash_identifier(event.actor.id),
        "reasons": [_redact_text(reason) for reason in reasons],
        "pii_redacted": True,
        "ledger_metadata_redacted": redacted or bool(metadata.get("metadata_redacted")),
    }
    _copy_safe_optional(metadata, security_event, "policy_result_hash")
    _copy_safe_optional(metadata, security_event, "policy_commit_sha")
    _copy_safe_optional(metadata, security_event, "execution_id")
    _copy_safe_optional(metadata, security_event, "probe_id")
    _copy_safe_optional(metadata, security_event, "readiness_status", source_key="overall_status")
    _copy_safe_optional(metadata, security_event, "readiness_blockers", source_key="blockers")
    _copy_safe_optional(metadata, security_event, "readiness_warnings", source_key="warnings")
    return security_event


def hash_identifier(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def contains_raw_tokens(records: Sequence[Mapping[str, Any]], tokens: tuple[str, ...]) -> bool:
    lowered = [token.lower() for token in tokens if token]
    if not lowered:
        return False
    for record in records:
        text = str(record).lower()
        if any(token in text for token in lowered):
            return True
    return False


def _extract_reasons(metadata: Mapping[str, object]) -> list[str]:
    raw = metadata.get("reasons")
    if raw is None:
        raw = metadata.get("reason")
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = re.split(r"[|,]", raw)
        return [part.strip() for part in parts if part.strip()]
    return [str(raw)]


def _metadata_string(metadata: Mapping[str, object], key: str) -> str | None:
    value = metadata.get(key)
    if value is None:
        return None
    if isinstance(value, bool | int | float):
        return str(value)
    if isinstance(value, str):
        if _looks_sensitive(key, value):
            return hash_identifier(value)
        return _redact_text(value)
    return _redact_text(str(value))


def _copy_safe_optional(
    metadata: Mapping[str, object],
    target: dict[str, Any],
    key: str,
    *,
    source_key: str | None = None,
) -> None:
    value = _metadata_string(metadata, source_key or key)
    if value is not None:
        target[key] = value


def _looks_sensitive(key: str, value: str) -> bool:
    lowered = key.lower()
    return any(token in lowered for token in _SENSITIVE_KEYS) or bool(_EMAIL_RE.search(value))


def _redact_text(value: str) -> str:
    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", value)
    redacted = _PHONE_RE.sub("[REDACTED_PHONE]", redacted)
    redacted = _ASSIGNED_SECRET_RE.sub(
        lambda match: f"{match.group(1)}=[REDACTED_SECRET]",
        redacted,
    )
    redacted = _BEARER_TOKEN_RE.sub("Bearer [REDACTED_SECRET]", redacted)
    return _KNOWN_TOKEN_RE.sub("[REDACTED_SECRET]", redacted)


def _level_for_event(event: AuditEvent, reasons: list[str]) -> str:
    reason_text = " ".join(reasons).lower()
    event_type = str(event.event_type)
    if (
        event_type == AuditEventType.ENFORCEMENT_MODE_ALERT.value
        or "bypass" in reason_text
        or "ledger_integrity_invalid" in reason_text
    ):
        return "critical"
    if event_type in {
        AuditEventType.EXECUTION_BLOCKED.value,
        AuditEventType.MANUAL_OVERRIDE_REJECTED.value,
    }:
        return "warning"
    if "fail_closed" in reason_text or "signature_invalid" in reason_text:
        return "warning"
    return "info"


def _is_fail_closed_event(event: AuditEvent, reasons: list[str]) -> bool:
    reason_text = " ".join(reasons).lower()
    return (
        str(event.event_type) == AuditEventType.EXECUTION_BLOCKED.value
        or "fail_closed" in reason_text
    )
