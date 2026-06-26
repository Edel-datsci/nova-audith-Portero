from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nova_auth.application.evidence_service import sha256_text
from nova_auth.domain.models import LineageGraph


class OpenLineageEventError(RuntimeError):
    """OpenLineage events are missing or malformed."""


def load_openlineage_events(path: str | Path) -> dict[str, LineageGraph]:
    event_path = Path(path)
    if not event_path.exists():
        raise OpenLineageEventError(f"openlineage_events_missing:{event_path}")
    graphs: dict[str, LineageGraph] = {}
    with event_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raise OpenLineageEventError("openlineage_event_malformed_json") from exc
            if not isinstance(raw, Mapping):
                raise OpenLineageEventError("openlineage_event_root_must_be_object")
            graph = _graph_from_event(raw)
            graphs[graph.lineage_ref] = graph
    if not graphs:
        raise OpenLineageEventError("openlineage_events_empty")
    return graphs


def _graph_from_event(event: Mapping[str, Any]) -> LineageGraph:
    job = event.get("job")
    run = event.get("run")
    if not isinstance(job, Mapping) or not isinstance(run, Mapping):
        raise OpenLineageEventError("openlineage_event_missing_job_or_run")
    namespace = _required_string(job.get("namespace"), "openlineage_job_namespace_missing")
    job_name = _required_string(job.get("name"), "openlineage_job_name_missing")
    run_id = _required_string(run.get("runId") or run.get("run_id"), "openlineage_run_id_missing")
    event_time = _timestamp(event.get("eventTime") or event.get("event_time"))
    inputs = _dataset_refs(event.get("inputs"))
    outputs = _dataset_refs(event.get("outputs"))
    event_type = _required_string(
        event.get("eventType") or event.get("event_type"),
        "event_type_missing",
    )
    complete = event_type.upper() == "COMPLETE" and bool(inputs) and bool(outputs)
    lineage_ref = f"openlineage://job/{namespace}/{job_name}/run/{run_id}"
    event_hash = sha256_text(json.dumps(event, sort_keys=True, separators=(",", ":"), default=str))
    return LineageGraph(
        schema_version="1.0",
        lineage_ref=lineage_ref,
        artifact_refs=outputs or [f"dataset://{namespace}/{job_name}/output_missing"],
        upstream_refs=inputs or [f"dataset://{namespace}/{job_name}/input_missing"],
        job_name=job_name,
        run_id=run_id,
        event_hash=event_hash,
        complete=complete,
        emitted_at=event_time,
    )


def _dataset_refs(raw: object) -> list[str]:
    if not isinstance(raw, list):
        return []
    refs: list[str] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        namespace = item.get("namespace")
        name = item.get("name")
        if (
            isinstance(namespace, str)
            and namespace.strip()
            and isinstance(name, str)
            and name.strip()
        ):
            refs.append(f"dataset://{namespace.strip()}/{name.strip()}")
    return list(dict.fromkeys(refs))


def _required_string(value: object, reason: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise OpenLineageEventError(reason)
    return value.strip()


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise OpenLineageEventError("openlineage_event_time_missing")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise OpenLineageEventError("openlineage_event_time_invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise OpenLineageEventError("openlineage_event_time_not_timezone_aware")
    return parsed.astimezone(UTC)
