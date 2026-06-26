from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

from nova_auth.domain.enums import AuditEventType

_SPAN_BY_EVENT_TYPE = {
    AuditEventType.EVIDENCE_CLAIM_CREATED.value: "evidence.ingest",
    AuditEventType.EVIDENCE_CLAIM_QUARANTINED.value: "evidence.ingest",
    AuditEventType.EVIDENCE_CLAIM_REJECTED.value: "evidence.ingest",
    AuditEventType.EVIDENCE_CLAIM_CLASSIFIED.value: "evidence.classify",
    AuditEventType.EVIDENCE_CLAIM_CLASSIFICATION_REJECTED.value: "evidence.classify",
    AuditEventType.WARRANT_ISSUED.value: "warrant.issue",
    AuditEventType.WARRANT_REVOKED.value: "warrant.verify",
    AuditEventType.ACTION_CLASSIFIED.value: "action.classify",
    AuditEventType.ACTION_TYPE_REGISTERED.value: "action.classify",
    AuditEventType.AUTHORIZATION_DECIDED.value: "authorization.decide",
    AuditEventType.EXECUTION_ATTEMPTED.value: "pep.authorize_for_execution",
    AuditEventType.EXECUTION_BLOCKED.value: "executor.mock.execute",
    AuditEventType.EXECUTION_COMPLETED.value: "executor.mock.execute",
    AuditEventType.PROBE_RECOMMENDED.value: "probe.recommend",
    AuditEventType.AGENT_TOOL_CALLED.value: "agent_tool.call",
    AuditEventType.AGENT_TOOL_BLOCKED.value: "agent_tool.call",
    AuditEventType.AGENT_TOOL_COMPLETED.value: "agent_tool.call",
}


def derive_metric_samples(events: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    samples: list[dict[str, Any]] = []
    for event in events:
        event_type = _str(event.get("event_type"))
        decision = _str(event.get("decision"))
        reasons = _reason_text(event)
        base_attributes = {
            "event_type": event_type,
            "decision": decision,
            "action_id": event.get("action_id") or "n/a",
        }
        samples.append(_metric("nova_auth_security_events_total", event, base_attributes))
        if event_type == AuditEventType.AUTHORIZATION_DECIDED.value:
            samples.append(
                _metric(
                    "nova_auth_authorization_decisions_total",
                    event,
                    {**base_attributes, "policy_bundle_id": event.get("policy_bundle_id") or "n/a"},
                )
            )
        if decision == "DENY" and ("fail_closed" in reasons or "unavailable" in reasons):
            samples.append(_metric("nova_auth_policy_fail_closed_total", event, base_attributes))
        if event_type.startswith("execution."):
            samples.append(_metric("nova_auth_pep_execution_total", event, base_attributes))
        if "warrant" in reasons and any(
            token in reasons for token in ("invalid", "expired", "signature")
        ):
            samples.append(
                _metric("nova_auth_warrant_verification_failure_total", event, base_attributes)
            )
        if "ledger_integrity_invalid" in reasons or "event_hash_mismatch" in reasons:
            samples.append(
                _metric("nova_auth_ledger_integrity_failure_total", event, base_attributes)
            )
        if "bypass" in reasons:
            samples.append(_metric("nova_auth_bypass_attempt_total", event, base_attributes))
        if event_type == AuditEventType.PROBE_RECOMMENDED.value:
            samples.append(_metric("nova_auth_probe_recommendations_total", event, base_attributes))
        if event_type.startswith("enforcement.mode."):
            samples.append(_metric("nova_auth_mode_changes_total", event, base_attributes))
        if event_type == AuditEventType.PRODUCTION_READINESS_REVIEWED.value:
            blockers = _int_value(event.get("readiness_blockers"))
            samples.append(
                {
                    "schema_version": "1.0",
                    "metric_name": "nova_auth_readiness_blockers",
                    "value": blockers,
                    "unit": "count",
                    "timestamp": event["timestamp"],
                    "attributes": base_attributes,
                }
            )
    return samples


def derive_span_records(events: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    spans: list[dict[str, Any]] = []
    for event in events:
        event_id = _str(event.get("event_id") or event.get("event_hash") or event.get("timestamp"))
        event_type = _str(event.get("event_type"))
        span_name = _SPAN_BY_EVENT_TYPE.get(event_type, "ledger.append")
        trace_hex = _hash_hex(f"trace:{event_id}")[:32]
        span_hex = _hash_hex(f"span:{event_id}")[:16]
        reasons = _reason_text(event)
        spans.append(
            {
                "schema_version": "1.0",
                "trace_id": trace_hex,
                "span_id": span_hex,
                "name": span_name,
                "start_time": event["timestamp"],
                "end_time": event["timestamp"],
                "status_code": "ERROR" if _is_error_span(event, reasons) else "OK",
                "attributes": {
                    "event_type": event_type,
                    "event_id": event.get("event_id"),
                    "action_id": event.get("action_id") or "n/a",
                    "decision": event.get("decision") or "n/a",
                    "policy_bundle_id": event.get("policy_bundle_id") or "n/a",
                    "pii_redacted": True,
                },
            }
        )
    return spans


def _metric(name: str, event: Mapping[str, Any], attributes: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "metric_name": name,
        "value": 1,
        "unit": "count",
        "timestamp": event["timestamp"],
        "attributes": attributes,
    }


def _is_error_span(event: Mapping[str, Any], reasons: str) -> bool:
    return (
        _str(event.get("level")) in {"warning", "critical"}
        or _str(event.get("decision")) == "DENY"
        or "invalid" in reasons
        or "bypass" in reasons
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


def _hash_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
