from __future__ import annotations

import csv
import hashlib
import io
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SUPPORTED_DOMAIN = "internal_bi_reporting_ops_sales"
KPI_SET_OPS = "ops"
KPI_SET_SALES = "sales"
MAX_DATASET_BYTES = 50 * 1024 * 1024
MANIFEST_SCHEMA_VERSION = "1.0"
CSV_INJECTION_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

# Minimal SMB KPI schemas: the required identity/grain columns plus at least one KPI
# measure column. These are deliberately small; enterprise lineage is a separate control.
OPS_REQUIRED_COLUMNS: tuple[str, ...] = ("period", "segment", "region")
OPS_KPI_COLUMNS: tuple[str, ...] = (
    "cycle_time",
    "lead_time",
    "on_time_delivery",
    "defect_rate",
    "productivity",
    "capacity_utilization",
)
SALES_REQUIRED_COLUMNS: tuple[str, ...] = ("period", "segment", "region")
SALES_KPI_COLUMNS: tuple[str, ...] = (
    "revenue",
    "conversion_rate",
    "average_order_value",
    "sales_cycle_days",
    "cac",
    "gross_margin",
    "retention_rate",
)
KPI_SCHEMAS: dict[str, dict[str, tuple[str, ...]]] = {
    KPI_SET_OPS: {"required": OPS_REQUIRED_COLUMNS, "kpis": OPS_KPI_COLUMNS},
    KPI_SET_SALES: {"required": SALES_REQUIRED_COLUMNS, "kpis": SALES_KPI_COLUMNS},
}


class DatasetTrustError(RuntimeError):
    """Local dataset import rejected, fail closed."""


@dataclass(frozen=True)
class DatasetManifest:
    schema_version: str
    dataset_id: str
    source_path: str
    source_sha256: str
    imported_at: datetime
    synthetic: bool
    domain: str
    kpi_set: str
    row_count: int
    expected_schema: tuple[str, ...]
    observed_columns: tuple[str, ...]
    kpi_columns_present: tuple[str, ...]
    validation_passed: bool
    reasons: tuple[str, ...]
    max_authority_tier: str
    production_ready: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "dataset_id": self.dataset_id,
            "source_path": self.source_path,
            "source_sha256": self.source_sha256,
            "imported_at": self.imported_at.isoformat(),
            "synthetic": self.synthetic,
            "domain": self.domain,
            "kpi_set": self.kpi_set,
            "row_count": self.row_count,
            "expected_schema": list(self.expected_schema),
            "observed_columns": list(self.observed_columns),
            "kpi_columns_present": list(self.kpi_columns_present),
            "validation_passed": self.validation_passed,
            "reasons": list(self.reasons),
            "max_authority_tier": self.max_authority_tier,
            "production_ready": self.production_ready,
        }


@dataclass
class DatasetTrustService:
    """Hash-binds and schema-validates local CSV datasets for SMB BI reporting.

    Invariants:
    - synthetic datasets stay marked synthetic and can never exceed demo authority;
    - the source file is hashed at import and re-checked, so post-import edits are caught;
    - a claim may only cite a dataset that validated and whose hash still matches;
    - invalid/unvalidated data can never raise an evidence claim above L0/L1.
    """

    _manifests: dict[str, DatasetManifest] = field(default_factory=dict)

    def import_local_csv(  # noqa: PLR0912, PLR0913
        self,
        *,
        dataset_id: str,
        source_path: str | Path,
        domain: str,
        kpi_set: str,
        synthetic: bool | None,
        expected_schema: tuple[str, ...] | None = None,
        imported_at: datetime | None = None,
    ) -> DatasetManifest:
        now = _utc(imported_at)
        reasons: list[str] = []
        path = Path(source_path)

        if synthetic is None:
            # Missing provenance must fail closed: an unmarked dataset could be passed off
            # as production data; we never default synthetic to false silently.
            raise DatasetTrustError("dataset_synthetic_flag_missing")
        if not dataset_id or dataset_id in self._manifests:
            raise DatasetTrustError("dataset_id_invalid_or_duplicate")
        if domain != SUPPORTED_DOMAIN:
            raise DatasetTrustError(f"dataset_domain_unsupported:{domain}")
        if kpi_set not in KPI_SCHEMAS:
            raise DatasetTrustError(f"dataset_kpi_set_unsupported:{kpi_set}")
        if not path.is_file():
            raise DatasetTrustError("dataset_source_missing")
        size = path.stat().st_size
        if size == 0:
            raise DatasetTrustError("dataset_source_empty")
        if size > MAX_DATASET_BYTES:
            raise DatasetTrustError("dataset_source_too_large")

        source_sha256 = _sha256_file(path)
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            raise DatasetTrustError("dataset_source_unreadable_or_bad_encoding") from exc
        rows = list(csv.reader(io.StringIO(text)))
        if not rows:
            raise DatasetTrustError("dataset_source_no_header")
        observed_columns = tuple(column.strip() for column in rows[0])
        data_rows = rows[1:]

        if len(set(observed_columns)) != len(observed_columns):
            reasons.append("duplicate_columns")
        if not data_rows:
            reasons.append("dataset_zero_rows")

        schema = KPI_SCHEMAS[kpi_set]
        missing_required = [
            column for column in schema["required"] if column not in observed_columns
        ]
        if missing_required:
            reasons.append("missing_required_columns:" + ",".join(missing_required))
        kpi_present = tuple(column for column in schema["kpis"] if column in observed_columns)
        if not kpi_present:
            reasons.append("no_supported_kpi_columns")

        # Schema spoofing: a caller-declared expected schema must match what the file holds.
        if expected_schema is not None and tuple(expected_schema) != observed_columns:
            reasons.append("declared_schema_does_not_match_observed")

        if self._has_formula_injection(data_rows):
            reasons.append("csv_formula_injection_detected")
        if self._has_duplicate_primary_key(observed_columns, data_rows):
            reasons.append("duplicate_primary_key")
        type_errors = self._kpi_type_errors(observed_columns, kpi_present, data_rows)
        if type_errors:
            reasons.append("kpi_non_numeric_values:" + ",".join(sorted(type_errors)[:5]))

        validation_passed = not reasons
        max_tier = self._max_authority_tier(synthetic=synthetic, validation_passed=validation_passed)
        manifest = DatasetManifest(
            schema_version=MANIFEST_SCHEMA_VERSION,
            dataset_id=dataset_id,
            source_path=str(path),
            source_sha256=source_sha256,
            imported_at=now,
            synthetic=synthetic,
            domain=domain,
            kpi_set=kpi_set,
            row_count=len(data_rows),
            expected_schema=tuple(expected_schema) if expected_schema else observed_columns,
            observed_columns=observed_columns,
            kpi_columns_present=kpi_present,
            validation_passed=validation_passed,
            reasons=tuple(reasons) if reasons else ("dataset_trust_validated",),
            max_authority_tier=max_tier,
        )
        self._manifests[dataset_id] = manifest
        return manifest

    def get_manifest(self, dataset_id: str) -> DatasetManifest | None:
        return self._manifests.get(dataset_id)

    def reverify_source(self, dataset_id: str) -> bool:
        """True only if the dataset still validates and its file hash is unchanged."""

        manifest = self._manifests.get(dataset_id)
        if manifest is None:
            return False
        path = Path(manifest.source_path)
        if not path.is_file():
            return False
        return manifest.validation_passed and _sha256_file(path) == manifest.source_sha256

    def authorize_claim_citation(
        self,
        *,
        dataset_id: str,
        requested_tier: str,
        claim_metrics: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Decide whether an evidence claim may cite this dataset at a requested tier."""

        reasons: list[str] = []
        manifest = self._manifests.get(dataset_id)
        if manifest is None:
            return {"allowed": False, "reasons": ["dataset_manifest_missing"], "max_authority_tier": "L0"}
        if not self.reverify_source(dataset_id):
            reasons.append("dataset_source_modified_after_import_or_invalid")
        missing_metrics = [
            metric for metric in claim_metrics if metric not in manifest.observed_columns
        ]
        if missing_metrics:
            reasons.append("claim_metrics_not_in_dataset:" + ",".join(missing_metrics))
        if _tier_rank(requested_tier) > _tier_rank(manifest.max_authority_tier):
            reasons.append(
                f"requested_tier_exceeds_dataset_authority:{requested_tier}>{manifest.max_authority_tier}"
            )
        return {
            "allowed": not reasons,
            "reasons": reasons or ["claim_citation_authorized"],
            "max_authority_tier": manifest.max_authority_tier,
            "synthetic": manifest.synthetic,
        }

    @staticmethod
    def _max_authority_tier(*, synthetic: bool, validation_passed: bool) -> str:
        if synthetic:
            # Synthetic data never exceeds demo/exploration authority.
            return "L0"
        if not validation_passed:
            return "L0"
        # A validated real local dataset supports descriptive/correlational reporting only.
        return "L1"

    @staticmethod
    def _has_formula_injection(data_rows: list[list[str]]) -> bool:
        for row in data_rows:
            for cell in row:
                stripped = cell.lstrip()
                if stripped[:1] in CSV_INJECTION_PREFIXES and not _is_plain_number(stripped):
                    return True
        return False

    @staticmethod
    def _has_duplicate_primary_key(columns: tuple[str, ...], data_rows: list[list[str]]) -> bool:
        key_candidates = [name for name in ("id", "event_id", "order_id", "record_id") if name in columns]
        if not key_candidates:
            return False
        key_index = columns.index(key_candidates[0])
        seen: set[str] = set()
        for row in data_rows:
            if key_index >= len(row):
                continue
            value = row[key_index].strip()
            if value in seen:
                return True
            seen.add(value)
        return False

    @staticmethod
    def _kpi_type_errors(
        columns: tuple[str, ...],
        kpi_present: tuple[str, ...],
        data_rows: list[list[str]],
    ) -> set[str]:
        errors: set[str] = set()
        for kpi in kpi_present:
            index = columns.index(kpi)
            for row in data_rows:
                if index >= len(row):
                    continue
                raw = row[index].strip()
                if raw in {"", "NA", "NaN", "null", "None"}:
                    continue
                try:
                    float(raw)
                except ValueError:
                    errors.add(kpi)
                    break
        return errors


def _is_plain_number(value: str) -> bool:
    try:
        float(value)
    except ValueError:
        return False
    return True


def _tier_rank(tier: str) -> int:
    return {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}.get(tier, -1)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("dataset trust timestamp must be timezone-aware")
    return value.astimezone(UTC)
