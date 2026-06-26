from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
import re

from nova_auth.application.evidence_service import sha256_text
from nova_auth.domain.models import SemanticMetricDefinition, canonical_json

_SEMANTIC_REF_RE = re.compile(r"^(?:metric|semantic)://(?P<metric>[A-Za-z0-9_.:-]+)@(?P<version>v[0-9]+)(?:#manifest_sha256:(?P<hash>[a-fA-F0-9]{64}))?$")

_DEFAULT_METRICS = {
    "cycle_time": "v1",
    "lead_time": "v1",
    "on_time_delivery": "v1",
    "defect_rate": "v1",
    "productivity": "v1",
    "cost_per_unit": "v1",
    "capacity_utilization": "v1",
    "downtime": "v1",
    "inventory_turnover": "v1",
    "supplier_compliance": "v1",
    "rework_rate": "v1",
    "revenue": "v1",
    "conversion_rate": "v1",
    "average_order_value": "v1",
    "sales_cycle_days": "v1",
    "cac": "v1",
    "gross_margin": "v1",
    "net_margin": "v3",
    "retention_rate": "v1",
}


@dataclass
class MockSemanticLayerAdapter:
    """Versioned semantic catalog.

    The adapter deliberately treats metric names as insufficient. A metric must resolve through
    a versioned ref such as ``metric://cycle_time@v1``; optional embedded manifest hashes are
    checked to detect metric-definition drift or forged semantic refs.
    """

    metrics: dict[str, SemanticMetricDefinition] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.metrics:
            return
        for metric, version in _DEFAULT_METRICS.items():
            ref = f"metric://{metric}@{version}"
            self.metrics[ref] = self._definition(ref=ref, metric=metric, version=version)

    def get_metric(self, ref: str) -> SemanticMetricDefinition | None:
        base_ref = strip_expected_manifest_hash(ref)
        return self.metrics.get(base_ref)

    def expected_manifest_hash(self, ref: str) -> str | None:
        match = _SEMANTIC_REF_RE.fullmatch(ref.strip())
        if match is None or match.group("hash") is None:
            return None
        return f"sha256:{match.group('hash').lower()}"

    def current_ref_for_metric(self, metric_name: str) -> str | None:
        candidates = [definition for definition in self.metrics.values() if definition.metric_name == metric_name]
        if not candidates:
            return None
        return sorted(candidates, key=lambda item: item.version)[-1].metric_ref

    def mutate_metric_for_test(self, ref: str, *, owner: str = "semantic_owner_v2") -> SemanticMetricDefinition:
        definition = self.metrics[strip_expected_manifest_hash(ref)]
        mutated = self._definition(
            ref=definition.metric_ref,
            metric=definition.metric_name,
            version=definition.version,
            owner=owner,
            dimensions=[*definition.dimensions, "mutated_definition"],
        )
        self.metrics[definition.metric_ref] = mutated
        return mutated

    def _definition(
        self,
        *,
        ref: str,
        metric: str,
        version: str,
        owner: str = "bi_semantic_owner",
        dimensions: list[str] | None = None,
    ) -> SemanticMetricDefinition:
        payload = {
            "metric_ref": ref,
            "metric_name": metric,
            "version": version,
            "owner": owner,
            "dimensions": dimensions or ["segment", "region", "channel", "day"],
        }
        manifest_hash = sha256_text(str(payload))
        return SemanticMetricDefinition(
            schema_version="1.0",
            metric_ref=ref,
            metric_name=metric,
            version=version,
            owner=owner,
            dimensions=dimensions or ["segment", "region", "channel", "day"],
            manifest_hash=manifest_hash,
            updated_at=datetime(2026, 6, 8, tzinfo=UTC),
        )


def parse_semantic_ref(ref: str) -> tuple[str | None, str | None]:
    match = _SEMANTIC_REF_RE.fullmatch(ref.strip())
    if match is None:
        return None, None
    return match.group("metric"), match.group("version")


def strip_expected_manifest_hash(ref: str) -> str:
    return ref.split("#manifest_sha256:", 1)[0]
