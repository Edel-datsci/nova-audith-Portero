"""Deterministic synthetic Ops/Sales BI data factory."""

from nova_auth.adapters.synthetic_data.generator import generate_synthetic_package
from nova_auth.adapters.synthetic_data.schemas import (
    ADVERSARIAL_SCENARIOS,
    AI_TASKS,
    EVIDENCE_ARTIFACTS,
    METRICS,
    OPS_TABLES,
    REGIMES,
    SALES_TABLES,
    SyntheticGenerationConfig,
    SyntheticGenerationResult,
)

__all__ = [
    "ADVERSARIAL_SCENARIOS",
    "AI_TASKS",
    "EVIDENCE_ARTIFACTS",
    "METRICS",
    "OPS_TABLES",
    "REGIMES",
    "SALES_TABLES",
    "SyntheticGenerationConfig",
    "SyntheticGenerationResult",
    "generate_synthetic_package",
]
