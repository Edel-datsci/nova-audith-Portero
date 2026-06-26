from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from nova_auth.adapters.lineage_openlineage.event_parser import load_openlineage_events
from nova_auth.domain.models import LineageGraph


@dataclass
class OpenLineageFileAdapter:
    """File-backed OpenLineage JSONL adapter."""

    events_path: str | Path
    graphs: dict[str, LineageGraph] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.graphs = load_openlineage_events(self.events_path)

    def resolve_lineage(self, ref: str) -> LineageGraph | None:
        return self.graphs.get(ref)
