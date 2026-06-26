from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from nova_auth.domain.enums import AuditEventType

ALERT_RULES = (
    "fail_closed_spike",
    "bypass_attempt",
    "invalid_signature_spike",
    "expired_warrant_usage",
    "scope_mismatch_spike",
    "mode_downgrade_attempt",
    "ledger_integrity_failure",
    "production_readiness_false_positive_attempt",
)


def derive_alert_records(events: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for event in events:
        event_type = _str(event.get("event_type"))
        reasons = _reason_text(event)
        decision = _str(event.get("decision"))
        if decision == "DENY" and ("fail_closed" in reasons or "unavailable" in reasons):
            _append(alerts, event, "fail_closed_spike", "deny_path_fail_closed")
        if "bypass" in reasons:
            _append(alerts, event, "bypass_attempt", "bypass_attempt_observed")
        if "invalid_signature" in reasons or "signature_invalid" in reasons:
            _append(alerts, event, "invalid_signature_spike", "invalid_signature_observed")
        if "expired_warrant" in reasons or "warrant_expired" in reasons:
            _append(alerts, event, "expired_warrant_usage", "expired_warrant_observed")
        if "scope_mismatch" in reasons or "warrant_ref_mismatch" in reasons:
            _append(alerts, event, "scope_mismatch_spike", "scope_mismatch_observed")
        if event_type == AuditEventType.ENFORCEMENT_MODE_ALERT.value and (
            "pep_pdp_mode_mismatch" in reasons
            or "downgrade" in reasons
            or "stale_mode_cache" in reasons
        ):
            _append(alerts, event, "mode_downgrade_attempt", "mode_integrity_alert")
        if "ledger_integrity_invalid" in reasons or "event_hash_mismatch" in reasons:
            _append(alerts, event, "ledger_integrity_failure", "ledger_integrity_failed")
        readiness_status = _str(event.get("readiness_status"))
        readiness_blockers = _int_value(event.get("readiness_blockers"))
        if (
            "self_attestation" in reasons
            or "production_readiness_false_positive_attempt" in reasons
            or (readiness_status == "pass" and readiness_blockers > 0)
        ):
            _append(
                alerts,
                event,
                "production_readiness_false_positive_attempt",
                "readiness_proof_misrepresentation",
            )
    return alerts


def _append(
    alerts: list[dict[str, Any]],
    event: Mapping[str, Any],
    rule: str,
    reason: str,
) -> None:
    alerts.append(
        {
            "schema_version": "1.0",
            "timestamp": event["timestamp"],
            "level": "critical"
            if rule in {"bypass_attempt", "ledger_integrity_failure"}
            else "warning",
            "alert_rule": rule,
            "event_type": event.get("event_type"),
            "event_id": event.get("event_id"),
            "action_id": event.get("action_id"),
            "warrant_id": event.get("warrant_id"),
            "policy_bundle_id": event.get("policy_bundle_id"),
            "actor_id_hash": event.get("actor_id_hash"),
            "reason": reason,
            "pii_redacted": True,
        }
    )


def _reason_text(event: Mapping[str, Any]) -> str:
    reasons = event.get("reasons")
    if isinstance(reasons, list):
        return " ".join(str(item).lower() for item in reasons)
    return str(reasons or "").lower()


def _str(value: object) -> str:
    return "" if value is None else str(value)


def _int_value(value: object) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return 0
