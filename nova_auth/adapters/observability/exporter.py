from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nova_auth.adapters.observability.alerts import derive_alert_records
from nova_auth.adapters.observability.logging import (
    REQUIRED_SECURITY_EVENT_KEYS,
    contains_raw_tokens,
    format_security_event,
)
from nova_auth.adapters.observability.otel import derive_metric_samples, derive_span_records
from nova_auth.domain.models import LedgerRecord


@dataclass(frozen=True)
class ObservabilityExportSummary:
    export_dir: Path
    security_events_path: Path
    metrics_path: Path
    spans_path: Path
    alerts_path: Path
    security_event_count: int
    metric_count: int
    span_count: int
    alert_count: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "export_dir": str(self.export_dir),
            "files": {
                "security_events": str(self.security_events_path),
                "metrics": str(self.metrics_path),
                "spans": str(self.spans_path),
                "alerts": str(self.alerts_path),
            },
            "counts": {
                "security_events": self.security_event_count,
                "metrics": self.metric_count,
                "spans": self.span_count,
                "alerts": self.alert_count,
            },
        }


def export_observability_records(
    records: list[LedgerRecord],
    export_dir: str | Path,
) -> ObservabilityExportSummary:
    target = Path(export_dir)
    target.mkdir(parents=True, exist_ok=True)
    security_events = [format_security_event(record) for record in records]
    metrics = derive_metric_samples(security_events)
    spans = derive_span_records(security_events)
    alerts = derive_alert_records(security_events)

    security_events_path = target / "security_events.jsonl"
    metrics_path = target / "metrics.jsonl"
    spans_path = target / "spans.jsonl"
    alerts_path = target / "alerts.jsonl"
    _write_jsonl(security_events_path, security_events)
    _write_jsonl(metrics_path, metrics)
    _write_jsonl(spans_path, spans)
    _write_jsonl(alerts_path, alerts)
    return ObservabilityExportSummary(
        export_dir=target,
        security_events_path=security_events_path,
        metrics_path=metrics_path,
        spans_path=spans_path,
        alerts_path=alerts_path,
        security_event_count=len(security_events),
        metric_count=len(metrics),
        span_count=len(spans),
        alert_count=len(alerts),
    )


def verify_observability_export(
    export_dir: str | Path,
    *,
    forbidden_tokens: tuple[str, ...] = (),
) -> dict[str, Any]:
    target = Path(export_dir)
    paths = {
        "security_events": target / "security_events.jsonl",
        "metrics": target / "metrics.jsonl",
        "spans": target / "spans.jsonl",
        "alerts": target / "alerts.jsonl",
    }
    reasons: list[str] = []
    parsed: dict[str, list[dict[str, Any]]] = {}
    for name, path in paths.items():
        if not path.exists():
            reasons.append(f"{name}_jsonl_missing")
            parsed[name] = []
            continue
        try:
            parsed[name] = _read_jsonl(path)
        except (json.JSONDecodeError, OSError) as exc:
            reasons.append(f"{name}_jsonl_parse_failed:{exc.__class__.__name__}")
            parsed[name] = []
    security_events = parsed.get("security_events", [])
    if not security_events:
        reasons.append("security_events_empty")
    else:
        for event in security_events:
            missing = [key for key in REQUIRED_SECURITY_EVENT_KEYS if key not in event]
            if missing:
                reasons.append("security_event_required_keys_missing:" + ",".join(missing))
            if event.get("pii_redacted") is not True:
                reasons.append("security_event_pii_redacted_not_true")
    for name in ("metrics", "spans", "alerts"):
        if not parsed.get(name):
            reasons.append(f"{name}_empty")
    all_records = [item for records in parsed.values() for item in records]
    if contains_raw_tokens(all_records, forbidden_tokens):
        reasons.append("raw_pii_token_found")
    return {
        "passed": not reasons,
        "reasons": reasons or ["observability_jsonl_verified"],
        "counts": {name: len(records) for name, records in parsed.items()},
        "files": {name: str(path) for name, path in paths.items()},
    }


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")))
            handle.write("\n")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            raw = json.loads(line)
            if not isinstance(raw, dict):
                raise json.JSONDecodeError("jsonl item must be an object", line, 0)
            records.append(raw)
    return records
