from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from nova_auth.adapters.data_quality_gx.checkpoint_runner import load_gx_validation_reports
from nova_auth.domain.models import QualityValidationReport


@dataclass
class GreatExpectationsDataQualityAdapter:
    """File-backed Great Expectations validation-result adapter."""

    gx_root: str | Path
    reports: dict[str, QualityValidationReport] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.reports = load_gx_validation_reports(self.gx_root)

    def get_report(
        self,
        ref: str,
        *,
        now: datetime | None = None,
    ) -> QualityValidationReport | None:
        report = self.reports.get(ref)
        if report is None:
            return None
        checked_at = _utc(now)
        if report.valid_until is not None and report.valid_until <= checked_at:
            return report.model_copy(update={"status": "stale"})
        return report


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("quality adapter timestamp must be timezone-aware")
    return value.astimezone(UTC)
