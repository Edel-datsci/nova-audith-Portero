from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from nova_auth.domain.enums import BlastLevel
from nova_auth.domain.models import ActionManifest, ActionScope, EvidenceScope, WarrantScope, WarrantToken


def is_expired(warrant: WarrantToken, *, at: datetime | None = None) -> bool:
    """Expired means not usable at the exact decision instant."""

    reference = at or datetime.now(UTC)
    if reference.tzinfo is None or reference.utcoffset() is None:
        raise ValueError("reference time must be timezone-aware")
    return warrant.valid_until <= reference.astimezone(UTC)


def scope_contains(warrant_scope: WarrantScope | EvidenceScope, action_scope: ActionScope) -> bool:
    return (
        set(action_scope.segments).issubset(set(warrant_scope.segments))
        and set(action_scope.regions).issubset(set(warrant_scope.regions))
        and set(action_scope.channels).issubset(set(warrant_scope.channels))
        and action_scope.horizon_days <= warrant_scope.horizon_days
    )


def action_type_allowed(warrant_scope: WarrantScope, action: ActionManifest) -> bool:
    return action.action_type in set(warrant_scope.valid_action_types)


def caps_cover_action(warrant: WarrantToken, action: ActionManifest) -> bool:
    if warrant.caps.max_population_pct is not None and action.scope.population_pct > warrant.caps.max_population_pct:
        return False

    if not _parameter_under_cap(action.parameters, "budget", warrant.caps.max_budget):
        return False
    if not _parameter_under_cap(action.parameters, "discount_pct", warrant.caps.max_discount_pct):
        return False
    return True


def population_exposure_valid_for_blast(population_pct: float, blast_level: BlastLevel) -> bool:
    """100% exposure is only valid when the blast assessment is explicitly high."""

    if population_pct == 100:
        return blast_level == BlastLevel.HIGH
    return True


def _parameter_under_cap(parameters: dict[str, Any], key: str, cap: float | None) -> bool:
    if cap is None:
        return True
    value = parameters.get(key)
    if value is None:
        return True
    if not isinstance(value, int | float):
        return False
    return float(value) <= cap
