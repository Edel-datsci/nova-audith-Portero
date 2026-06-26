from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.evidence_trust_service import strip_expected_manifest_hash
from nova_auth.domain.models import SemanticMetricDefinition


class SemanticManifestError(RuntimeError):
    """A semantic manifest is missing or malformed."""


def load_dbt_semantic_definitions(
    *,
    manifest_path: str | Path | None = None,
    semantic_manifest_path: str | Path | None = None,
) -> dict[str, SemanticMetricDefinition]:
    definitions: dict[str, SemanticMetricDefinition] = {}
    for source_path in (manifest_path, semantic_manifest_path):
        if source_path is None or not str(source_path).strip():
            continue
        raw = _load_json(Path(source_path))
        for metric in _iter_metric_payloads(raw):
            definition = _definition_from_payload(metric)
            definitions[definition.metric_ref] = definition
    if not definitions:
        raise SemanticManifestError("dbt_semantic_manifest_contains_no_metrics")
    return dict(sorted(definitions.items()))


def stable_semantic_manifest_hash(metric_payload: Mapping[str, Any]) -> str:
    payload = _json_ready(metric_payload)
    return sha256_text(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    )


def _definition_from_payload(metric_payload: Mapping[str, Any]) -> SemanticMetricDefinition:
    name = _required_name(metric_payload, "name", "metric_name")
    version = _version(metric_payload)
    metric_ref = _string(metric_payload.get("metric_ref") or metric_payload.get("ref"))
    if metric_ref is None:
        metric_ref = f"metric://{name}@{version}"
    owner = _owner(metric_payload)
    dimensions = _dimensions(metric_payload)
    updated_at = _timestamp(metric_payload.get("updated_at") or metric_payload.get("created_at"))
    canonical_payload = {
        "metric_ref": metric_ref,
        "name": name,
        "version": version,
        "owner": owner,
        "dimensions": dimensions,
        "definition": _json_ready(dict(metric_payload)),
    }
    return SemanticMetricDefinition(
        schema_version="1.0",
        metric_ref=strip_expected_manifest_hash(metric_ref),
        metric_name=name,
        version=version,
        owner=owner,
        dimensions=dimensions,
        manifest_hash=stable_semantic_manifest_hash(canonical_payload),
        updated_at=updated_at,
    )


def _iter_metric_payloads(raw: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    yield from _iter_metrics_key(raw)
    yield from _iter_node_metrics(raw)
    yield from _iter_semantic_model_metrics(raw)


def _iter_metrics_key(raw: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    metrics = raw.get("metrics")
    if isinstance(metrics, list):
        for item in metrics:
            if isinstance(item, Mapping):
                yield item
    elif isinstance(metrics, Mapping):
        for item in metrics.values():
            if isinstance(item, Mapping):
                yield item


def _iter_node_metrics(raw: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    nodes = raw.get("nodes")
    if isinstance(nodes, Mapping):
        for item in nodes.values():
            if not isinstance(item, Mapping):
                continue
            resource_type = _string(item.get("resource_type"))
            if resource_type in {"metric", "semantic_metric"}:
                yield item


def _iter_semantic_model_metrics(raw: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    semantic_models = raw.get("semantic_models")
    if isinstance(semantic_models, list):
        for model in semantic_models:
            if not isinstance(model, Mapping):
                continue
            model_metrics = model.get("metrics")
            if isinstance(model_metrics, list):
                for metric in model_metrics:
                    if isinstance(metric, Mapping):
                        merged = dict(metric)
                        merged.setdefault("semantic_model", model.get("name"))
                        yield merged


def _load_json(path: Path) -> Mapping[str, Any]:
    if not path.exists():
        raise SemanticManifestError(f"dbt_semantic_manifest_missing:{path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SemanticManifestError(f"dbt_semantic_manifest_malformed:{path}") from exc
    if not isinstance(raw, Mapping):
        raise SemanticManifestError("dbt_semantic_manifest_root_must_be_object")
    return raw


def _required_name(payload: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        value = _string(payload.get(key))
        if value:
            return value
    raise SemanticManifestError("dbt_metric_name_missing")


def _version(payload: Mapping[str, Any]) -> str:
    value = _string(payload.get("version") or _nested(payload, "meta", "nova_auth", "version"))
    if value is None:
        return "v1"
    return value if value.startswith("v") else f"v{value}"


def _owner(payload: Mapping[str, Any]) -> str:
    return (
        _string(payload.get("owner"))
        or _string(_nested(payload, "meta", "owner"))
        or _string(_nested(payload, "meta", "nova_auth", "owner"))
        or "dbt_semantic_owner"
    )


def _dimensions(payload: Mapping[str, Any]) -> list[str]:
    raw = payload.get("dimensions") or payload.get("dimension_names")
    result: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                result.append(item)
            elif isinstance(item, Mapping):
                name = _string(item.get("name"))
                if name:
                    result.append(name)
    if not result:
        result = ["segment", "region", "channel", "day"]
    return list(dict.fromkeys(result))


def _timestamp(value: object) -> datetime:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            parsed = None
        if parsed is not None and parsed.tzinfo is not None and parsed.utcoffset() is not None:
            return parsed.astimezone(UTC)
    return datetime(2026, 6, 9, tzinfo=UTC)


def _nested(payload: Mapping[str, Any], *keys: str) -> object:
    current: object = payload
    for key in keys:
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)
    return current


def _string(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _json_ready(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(key): _json_ready(item) for key, item in sorted(value.items())}
    if isinstance(value, list):
        return [_json_ready(item) for item in value]
    if isinstance(value, str | int | float | bool) or value is None:
        return value
    return str(value)
