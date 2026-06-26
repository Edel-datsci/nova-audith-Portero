from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from nova_auth.adapters.semantic_dbt.manifest_parser import (
    _definition_from_payload,
    load_dbt_semantic_definitions,
)
from nova_auth.application.evidence_trust_service import (
    parse_semantic_ref,
    strip_expected_manifest_hash,
)
from nova_auth.domain.models import SemanticMetricDefinition


@dataclass
class DbtSemanticLayerAdapter:
    """File-backed dbt/MetricFlow semantic adapter."""

    manifest_path: str | Path | None = None
    semantic_manifest_path: str | Path | None = None
    metrics: dict[str, SemanticMetricDefinition] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.metrics = load_dbt_semantic_definitions(
            manifest_path=self.manifest_path,
            semantic_manifest_path=self.semantic_manifest_path,
        )

    def get_metric(self, ref: str) -> SemanticMetricDefinition | None:
        base_ref = strip_expected_manifest_hash(ref)
        return self.metrics.get(base_ref)

    def expected_manifest_hash(self, ref: str) -> str | None:
        if "#manifest_sha256:" not in ref:
            return None
        expected = ref.rsplit("#manifest_sha256:", 1)[-1].strip().lower()
        return f"sha256:{expected}" if len(expected) == 64 else None

    def current_ref_for_metric(self, metric_name: str) -> str | None:
        candidates = [
            definition
            for definition in self.metrics.values()
            if definition.metric_name == metric_name
        ]
        if not candidates:
            return None
        return sorted(candidates, key=lambda item: item.version)[-1].metric_ref

    def mutate_metric_for_test(
        self,
        ref: str,
        *,
        owner: str = "semantic_owner_v2",
    ) -> SemanticMetricDefinition:
        definition = self.metrics[strip_expected_manifest_hash(ref)]
        mutated_payload = {
            "name": definition.metric_name,
            "version": definition.version,
            "owner": owner,
            "dimensions": [*definition.dimensions, "mutated_definition"],
        }
        mutated = _definition_from_payload(mutated_payload)
        self.metrics[definition.metric_ref] = mutated
        return mutated

    @staticmethod
    def parse_ref(ref: str) -> tuple[str | None, str | None]:
        return parse_semantic_ref(ref)
