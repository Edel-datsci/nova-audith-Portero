from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from nova_auth.application.evidence_service import sha256_text
from nova_auth.domain.models import QualityValidationReport


class GreatExpectationsResultError(RuntimeError):
    """Great Expectations result files are missing or malformed."""


def load_gx_validation_reports(root: str | Path) -> dict[str, QualityValidationReport]:
    root_path = Path(root)
    validation_dir = root_path / "validation_results"
    if not validation_dir.exists():
        raise GreatExpectationsResultError(f"gx_validation_results_missing:{validation_dir}")
    reports: dict[str, QualityValidationReport] = {}
    for path in sorted(validation_dir.glob("*.json")):
        raw = _load_json(path)
        report = _report_from_payload(raw)
        reports[report.quality_ref] = report
    if not reports:
        raise GreatExpectationsResultError("gx_validation_results_empty")
    return reports


def stable_gx_report_hash(payload: Mapping[str, Any]) -> str:
    unsigned = {
        key: value
        for key, value in payload.items()
        if key not in {"report_hash", "signature", "signature_valid"}
    }
    return sha256_text(
        json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    )


def _report_from_payload(payload: Mapping[str, Any]) -> QualityValidationReport:
    quality_ref = _string(
        payload.get("quality_ref") or _nested(payload, "meta", "nova_auth", "quality_ref")
    )
    if quality_ref is None:
        raise GreatExpectationsResultError("gx_quality_ref_missing")
    generated_at = _timestamp(
        payload.get("generated_at")
        or _nested(payload, "meta", "run_id", "run_time")
        or _nested(payload, "run_id", "run_time")
    )
    expires_at = _optional_timestamp(
        payload.get("expires_at") or _nested(payload, "meta", "nova_auth", "expires_at")
    )
    if expires_at is None:
        expires_at = generated_at + timedelta(days=7)
    failed_count = _failed_expectation_count(payload)
    success = payload.get("success")
    passed = bool(success is True and failed_count == 0)
    status = "passed" if passed else "failed"
    computed_hash = stable_gx_report_hash(payload)
    declared_hash = _string(payload.get("report_hash"))
    signature = _string(payload.get("signature"))
    signature_valid = bool(
        (declared_hash is None or declared_hash == computed_hash)
        and signature == _local_signature(computed_hash)
    )
    return QualityValidationReport(
        schema_version="1.0",
        quality_ref=quality_ref,
        artifact_ref=_string(payload.get("artifact_ref")),
        status=status,  # type: ignore[arg-type]
        report_hash=computed_hash,
        generated_at=generated_at,
        valid_until=expires_at,
        signature_valid=signature_valid,
        expectation_suite=_string(
            payload.get("expectation_suite_name") or payload.get("expectation_suite")
        ),
        metric_refs=_metric_refs(payload),
    )


def _failed_expectation_count(payload: Mapping[str, Any]) -> int:
    stats = payload.get("statistics")
    if isinstance(stats, Mapping):
        unsuccessful = stats.get("unsuccessful_expectations")
        if isinstance(unsuccessful, int):
            return unsuccessful
    results = payload.get("results")
    if isinstance(results, list):
        return sum(
            1
            for item in results
            if isinstance(item, Mapping) and item.get("success") is False
        )
    return 0


def _metric_refs(payload: Mapping[str, Any]) -> list[str]:
    raw = payload.get("metric_refs") or _nested(payload, "meta", "nova_auth", "metric_refs")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str) and item.strip()]


def _load_json(path: Path) -> Mapping[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise GreatExpectationsResultError(f"gx_validation_result_malformed:{path}") from exc
    if not isinstance(raw, Mapping):
        raise GreatExpectationsResultError("gx_validation_result_root_must_be_object")
    return raw


def _timestamp(value: object) -> datetime:
    parsed = _optional_timestamp(value)
    if parsed is None:
        raise GreatExpectationsResultError("gx_generated_at_missing_or_invalid")
    return parsed


def _optional_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _nested(payload: Mapping[str, Any], *keys: str) -> object:
    current: object = payload
    for key in keys:
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)
    return current


def _string(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _local_signature(report_hash: str) -> str:
    return f"local-gx:{report_hash.removeprefix('sha256:')}"
