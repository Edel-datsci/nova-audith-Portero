from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from nova_auth.adapters.observability.exporter import (
    ObservabilityExportSummary,
    export_observability_records,
)
from nova_auth.application.ledger_service import LedgerService


@dataclass
class AlertingService:
    """Application facade for local SIEM/OTel export.

    It derives observability records from the append-only ledger. It does not
    authorize actions and does not mutate existing ledger entries.
    """

    ledger_service: LedgerService

    def export_local_jsonl(self, export_dir: str | Path) -> ObservabilityExportSummary:
        return export_observability_records(self.ledger_service.records(), export_dir)
