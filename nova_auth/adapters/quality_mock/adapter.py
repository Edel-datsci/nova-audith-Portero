from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from nova_auth.application.evidence_service import sha256_text
from nova_auth.domain.models import QualityValidationReport


@dataclass
class MockDataQualityAdapter:
    """Mock Great-Expectations-like validation adapter.

    Ref semantics for MVP:
    - refs containing ``fake`` or ``forged`` fail signature validation;
    - refs containing ``expired`` or ``stale`` are stale;
    - refs containing ``failed`` fail quality checks;
    - otherwise the report passes.
    """

    def get_report(self, ref: str, *, now: datetime | None = None) -> QualityValidationReport | None:
        checked_at = _utc(now)
        lowered = ref.lower()
        if not ref.startswith(("quality://", "gx://")):
            return None
        signature_valid = "fake" not in lowered and "forged" not in lowered
        if "failed" in lowered:
            status = "failed"
        elif "expired" in lowered or "stale" in lowered:
            status = "stale"
        else:
            status = "passed"
        valid_until = checked_at + timedelta(days=7)
        if status == "stale":
            valid_until = checked_at - timedelta(seconds=1)
        payload = {
            "quality_ref": ref,
            "status": status,
            "signature_valid": signature_valid,
            "valid_until": valid_until.isoformat(),
        }
        return QualityValidationReport(
            schema_version="1.0",
            quality_ref=ref,
            artifact_ref=None,
            status=status,  # type: ignore[arg-type]
            report_hash=sha256_text(str(payload)),
            generated_at=checked_at - timedelta(hours=1),
            valid_until=valid_until,
            signature_valid=signature_valid,
            expectation_suite="gx_ops_sales_synthetic_v1",
            metric_refs=[],
        )


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("quality adapter timestamp must be timezone-aware")
    return value.astimezone(UTC)
