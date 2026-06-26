from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from nova_auth.application.evidence_service import sha256_text
from nova_auth.domain.models import LineageGraph


@dataclass
class MockLineageAdapter:
    """Mock OpenLineage-like adapter for synthetic Ops/Sales data flows."""

    def resolve_lineage(self, ref: str) -> LineageGraph | None:
        lowered = ref.lower()
        if not ref.startswith(("lineage://", "openlineage://")):
            return None
        if "fake" in lowered or "forged" in lowered:
            return None
        complete = "incomplete" not in lowered
        run_id = ref.rstrip("/").rsplit("/", 1)[-1].replace(":", "_")
        artifact_ref = f"synthetic://ops_sales/{run_id}/results.json"
        artifact_refs = [
            artifact_ref,
            f"synthetic://ops_sales/{run_id}/dashboard_snapshot.json",
        ]
        if "assignment_log" in lowered:
            artifact_ref = f"synthetic://ops_sales/{run_id}/assignment_log/results.json"
            artifact_refs = [artifact_ref]
        payload = {"lineage_ref": ref, "complete": complete, "artifact_refs": artifact_refs}
        return LineageGraph(
            schema_version="1.0",
            lineage_ref=ref,
            artifact_refs=artifact_refs,
            upstream_refs=["synthetic://generator/nova_synth@v0", "semantic://ops_sales_manifest@v1"],
            job_name="synthetic_ops_sales_pipeline",
            run_id=ref.rsplit("/", 1)[-1].replace(":", "_"),
            event_hash=sha256_text(str(payload)),
            complete=complete,
            emitted_at=datetime(2026, 6, 8, tzinfo=UTC),
        )
