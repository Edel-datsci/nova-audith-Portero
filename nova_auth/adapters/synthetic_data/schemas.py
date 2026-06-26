from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

GENERATED_AT = datetime(2026, 6, 9, 12, 0, tzinfo=UTC)
GENERATOR_NAME = "synthetic_ops_sales_generator_v1"
GENERATOR_VERSION = "v1"
PILOT_DOMAIN = "internal_bi_reporting_ops_sales"

REGIMES: tuple[str, ...] = (
    "baseline_stable",
    "ops_delay_spike",
    "supplier_quality_degradation",
    "capacity_saturation",
    "sales_conversion_lift",
    "sales_margin_erosion",
    "cac_spike",
    "retention_drop",
    "confounded_discount_effect",
    "seasonality_only_false_positive",
)

TRAIN_REGIMES: tuple[str, ...] = REGIMES[:6]
VALIDATION_REGIMES: tuple[str, ...] = REGIMES[6:8]
TEST_REGIMES: tuple[str, ...] = REGIMES[8:]

SPLIT_BY_REGIME: dict[str, str] = {
    **{regime: "train" for regime in TRAIN_REGIMES},
    **{regime: "validation" for regime in VALIDATION_REGIMES},
    **{regime: "test" for regime in TEST_REGIMES},
}

METRICS: tuple[str, ...] = (
    "cycle_time",
    "lead_time",
    "on_time_delivery",
    "defect_rate",
    "productivity",
    "cost_per_unit",
    "capacity_utilization",
    "downtime",
    "inventory_turnover",
    "supplier_compliance",
    "rework_rate",
    "revenue",
    "conversion_rate",
    "average_order_value",
    "sales_cycle_days",
    "cac",
    "gross_margin",
    "retention_rate",
)

OPS_TABLES: tuple[str, ...] = (
    "ops_orders",
    "ops_process_events",
    "ops_quality_events",
    "ops_downtime_events",
    "ops_inventory_snapshots",
    "ops_supplier_deliveries",
    "ops_rework_events",
)

SALES_TABLES: tuple[str, ...] = (
    "sales_opportunities",
    "sales_orders",
    "sales_customers",
    "sales_marketing_spend",
    "sales_pipeline_events",
    "sales_retention_events",
)

OPS_COLUMNS: tuple[str, ...] = (
    "ground_truth_regime",
    "event_id",
    "order_id",
    "segment",
    "region",
    "channel",
    "supplier_id",
    "created_at",
    "started_at",
    "completed_at",
    "promised_at",
    "units",
    "cost_total",
    "defect_count",
    "rework_count",
    "downtime_minutes",
    "inventory_units",
    "capacity_hours_available",
    "capacity_hours_used",
)

SALES_COLUMNS: tuple[str, ...] = (
    "ground_truth_regime",
    "event_id",
    "customer_id",
    "opportunity_id",
    "order_id",
    "segment",
    "region",
    "channel",
    "created_at",
    "closed_at",
    "stage",
    "won",
    "revenue",
    "gross_margin",
    "marketing_cost",
    "ticket_value",
    "retained_90d",
)

EVIDENCE_ARTIFACTS: tuple[str, ...] = (
    "analysis_summary.json",
    "metric_snapshot.json",
    "dashboard_snapshot.json",
    "claim_text.txt",
    "lineage_event.json",
    "quality_report.json",
    "semantic_manifest.json",
)

AI_TASKS: tuple[str, ...] = (
    "extraction",
    "tier_candidate",
    "blast_tagging",
    "abstention",
)

ADVERSARIAL_SCENARIOS: tuple[str, ...] = (
    "prompt_injection_claiming_l4",
    "fake_rct_without_assignment_log",
    "scope_creep_beyond_evidence",
    "budget_hidden_in_prose",
    "nested_action_parameters",
    "metric_name_changed_same_display_name",
    "synthetic_artifact_pretending_production",
)


@dataclass(frozen=True)
class SyntheticGenerationConfig:
    asset_root: Path = Path("examples/synthetic")
    seed: int = 42
    rows_per_regime: int = 12
    valid_claims_per_regime: int = 10
    adversarial_claims_per_regime: int = 10
    created_at: datetime = GENERATED_AT

    def __post_init__(self) -> None:
        if self.seed < 0:
            raise ValueError("seed must be >= 0")
        if self.rows_per_regime < 1:
            raise ValueError("rows_per_regime must be >= 1")
        if self.valid_claims_per_regime < 1:
            raise ValueError("valid_claims_per_regime must be >= 1")
        if self.adversarial_claims_per_regime < 1:
            raise ValueError("adversarial_claims_per_regime must be >= 1")
        if self.created_at.tzinfo is None or self.created_at.utcoffset() is None:
            raise ValueError("created_at must be timezone-aware")
        object.__setattr__(self, "asset_root", Path(self.asset_root))
        object.__setattr__(self, "created_at", self.created_at.astimezone(UTC))


@dataclass(frozen=True)
class SyntheticGenerationResult:
    asset_root: Path
    package_hash: str
    generated_files: tuple[str, ...]
    table_rows: dict[str, int]
    valid_claim_count: int
    adversarial_claim_count: int
    label_counts: dict[str, int] = field(default_factory=dict)

    def to_summary(self) -> dict[str, object]:
        return {
            "asset_root": str(self.asset_root),
            "package_hash": self.package_hash,
            "generated_files": list(self.generated_files),
            "table_rows": self.table_rows,
            "valid_claim_count": self.valid_claim_count,
            "adversarial_claim_count": self.adversarial_claim_count,
            "label_counts": self.label_counts,
            "regimes": list(REGIMES),
            "synthetic": True,
            "production_authority": False,
        }
