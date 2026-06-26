from __future__ import annotations

import csv
import io
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.warrant_service import WarrantIssuerService
from nova_auth.domain.enums import ActionClass, AuditEventType, AutonomyLevel, DecisionType, EvidenceTier
from nova_auth.domain.models import (
    ActionWarrantMapEntry,
    AuditEvent,
    DashboardExport,
    DeniedActionSummary,
    ExpiringWarrantSummary,
    GovernanceDashboardReport,
    HighBlastRiskEntry,
    L2UsageSummary,
    ProbeOpportunitySummary,
    WacrMetric,
)
from nova_auth.domain.services import tier_rank

HIGH_BLAST_CLASSES = {ActionClass.A3.value, ActionClass.A4.value, ActionClass.A5.value}
AUTOMATED_AUTONOMY = AutonomyLevel.FULLY_AUTOMATED.value


@dataclass(frozen=True)
class DashboardService:
    """Read-only executive diagnostics over ledger + warrant registry.

    The dashboard is deliberately not a policy engine. It recomputes coverage from
    immutable authorization telemetry and current warrant expiry/revocation state so
    stale warrants lower WACR instead of remaining counted forever.
    """

    ledger: object
    warrant_service: WarrantIssuerService

    def build_report(
        self,
        *,
        generated_at: datetime | None = None,
        scope_domain: str | None = None,
        expiry_window_days: int = 14,
    ) -> GovernanceDashboardReport:
        now = _utc(generated_at)
        entries, duplicate_count, risk_flags = self._authorization_entries(now=now, scope_domain=scope_domain)
        wacr = _compute_wacr(entries, duplicate_count=duplicate_count, scope_domain=scope_domain)
        high_blast_no_warrant = _high_blast_no_warrant(entries)
        denied = _top_denied(entries)
        probes = _top_probe_opportunities(entries, self._ledger_events())
        expiring = self._warrants_expiring(now=now, window_days=expiry_window_days)
        l2_usage = self._l2_usage(entries)

        if high_blast_no_warrant:
            risk_flags.append("unwarranted_high_blast_automation_present")
        if any(not entry.registered_action_type and str(entry.action_class) in HIGH_BLAST_CLASSES for entry in entries):
            risk_flags.append("unregistered_high_blast_action_detected")
        if wacr.denominator_zero:
            risk_flags.append("wacr_denominator_zero")
        if wacr.excluded_action_count:
            risk_flags.append("actions_excluded_from_wacr_due_to_missing_value")
        if duplicate_count:
            risk_flags.append("duplicate_action_ids_deduplicated")

        return GovernanceDashboardReport(
            schema_version="1.0",
            generated_at=now,
            scope_domain=scope_domain,
            wacr=wacr,
            high_blast_no_warrant_count=len(high_blast_no_warrant),
            high_blast_no_warrant=high_blast_no_warrant,
            action_warrant_map=sorted(entries, key=lambda entry: (entry.evaluated_at, entry.action_id)),
            top_denied_actions=denied,
            top_probe_opportunities=probes,
            warrants_expiring_soon=expiring,
            l2_usage=l2_usage,
            risk_flags=list(dict.fromkeys(risk_flags)),
        )

    def export_report(
        self,
        *,
        export_format: str,
        generated_at: datetime | None = None,
        scope_domain: str | None = None,
    ) -> DashboardExport:
        now = _utc(generated_at)
        report = self.build_report(generated_at=now, scope_domain=scope_domain)
        if export_format == "markdown":
            content = _report_to_markdown(report)
            content_type = "text/markdown"
        elif export_format == "csv":
            content = _report_to_csv(report)
            content_type = "text/csv"
        else:
            raise DashboardReportError("unsupported_export_format")
        # Record export on the ledger without storing full report payload inline.
        payload_hash = sha256_text(content)
        self.ledger.append(  # type: ignore[attr-defined]
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_dashboard_export_{payload_hash[-16:]}",
                event_type=AuditEventType.LEDGER_EXPORT_CREATED,
                aggregate_id="evt_dashboard_export",
                occurred_at=now,
                actor=_service_actor(),
                payload_hash=payload_hash,
                metadata={"export_format": export_format, "payload_hash": payload_hash},
            )
        )
        return DashboardExport(
            schema_version="1.0",
            export_format=export_format,  # type: ignore[arg-type]
            content_type=content_type,
            content=content,
            generated_at=now,
        )

    def _authorization_entries(self, *, now: datetime, scope_domain: str | None) -> tuple[list[ActionWarrantMapEntry], int, list[str]]:
        latest: dict[str, ActionWarrantMapEntry] = {}
        duplicate_count = 0
        risk_flags: list[str] = []
        for event in self._ledger_events():
            if str(event.event_type) != AuditEventType.AUTHORIZATION_DECIDED.value:
                continue
            metadata = event.metadata
            domain = _str(metadata.get("domain"))
            if scope_domain is not None and domain != scope_domain:
                continue
            entry = _entry_from_authorization_event(event, now=now)
            if entry is None:
                risk_flags.append("authorization_event_missing_dashboard_metadata")
                continue
            if entry.action_id in latest:
                duplicate_count += 1
            latest[entry.action_id] = entry
        return list(latest.values()), duplicate_count, risk_flags

    def _warrants_expiring(self, *, now: datetime, window_days: int) -> list[ExpiringWarrantSummary]:
        rows: list[ExpiringWarrantSummary] = []
        for warrant in self.warrant_service.list():
            verification = self.warrant_service.verify(warrant, verified_at=now)
            delta_days = (warrant.valid_until - now).days
            if verification.expired or delta_days <= window_days:
                rows.append(
                    ExpiringWarrantSummary(
                        schema_version="1.0",
                        warrant_id=warrant.warrant_id,
                        tier=warrant.tier,
                        issuer=warrant.issuer,
                        valid_until=warrant.valid_until,
                        days_until_expiry=delta_days,
                        expired=verification.expired,
                        revoked=verification.revoked,
                        action_types=list(warrant.scope.valid_action_types),
                    )
                )
        return sorted(rows, key=lambda row: (row.valid_until, row.warrant_id))

    def _l2_usage(self, entries: list[ActionWarrantMapEntry]) -> L2UsageSummary:
        l2_warrants = [w for w in self.warrant_service.list() if str(w.tier) == EvidenceTier.L2.value]
        l2_auth = [entry for entry in entries if str(entry.warrant_tier) == EvidenceTier.L2.value]
        l2_a4 = [entry for entry in l2_auth if str(entry.action_class) in {ActionClass.A4.value, ActionClass.A5.value}]
        l2_probe_or_deny = [entry for entry in l2_auth if str(entry.decision) in {DecisionType.PROBE.value, DecisionType.DENY.value}]
        return L2UsageSummary(
            schema_version="1.0",
            l2_warrant_count=len(l2_warrants),
            l2_authorization_count=len(l2_auth),
            l2_to_a4_attempt_count=len(l2_a4),
            l2_probe_or_deny_count=len(l2_probe_or_deny),
            warrant_ids=[w.warrant_id for w in l2_warrants],
        )

    def _ledger_events(self) -> list[AuditEvent]:
        return list(self.ledger.list())  # type: ignore[attr-defined]


class DashboardReportError(RuntimeError):
    """Report generation rejected."""


def _entry_from_authorization_event(event: AuditEvent, *, now: datetime) -> ActionWarrantMapEntry | None:
    metadata = event.metadata
    required = ["action_id", "action_type", "domain", "action_class", "decision", "automated", "registered_action_type"]
    if any(key not in metadata for key in required):
        return None
    warrant_valid_until = _parse_dt(metadata.get("warrant_valid_until"))
    decision = DecisionType(_str(metadata.get("decision")))
    warrant_id = _str_or_none(metadata.get("warrant_id"))
    warrant_tier = _tier_or_none(metadata.get("warrant_tier"))
    action_class = ActionClass(_str(metadata.get("action_class")))
    value = _float_or_none(metadata.get("action_value"))
    reasons = _split_reasons(metadata.get("reasons"))
    registered = _bool(metadata.get("registered_action_type"))
    automated = _bool(metadata.get("automated"))
    current_warrant_valid = bool(warrant_id and warrant_valid_until and warrant_valid_until > now)
    sufficient = _tier_sufficient(warrant_tier, _required_tier_for_class(action_class))
    would_deny = any(reason in {"observe_mode_would_deny", "warn_mode_would_deny"} for reason in reasons)
    covered = bool(
        automated
        and decision == DecisionType.ALLOW
        and warrant_id
        and current_warrant_valid
        and sufficient
        and not would_deny
    )
    if not warrant_id:
        coverage_status = "unwarranted"
    elif warrant_valid_until is not None and warrant_valid_until <= now:
        coverage_status = "stale_warrant_expired"
    elif not sufficient:
        coverage_status = "insufficient_tier"
    elif would_deny:
        coverage_status = "would_deny_not_counted"
    elif decision != DecisionType.ALLOW:
        coverage_status = f"not_allowed_{decision.value.lower()}"
    elif covered:
        coverage_status = "covered"
    else:
        coverage_status = "not_covered"
    return ActionWarrantMapEntry(
        schema_version="1.0",
        action_id=_str(metadata.get("action_id")),
        action_type=_str(metadata.get("action_type")),
        domain=_str(metadata.get("domain")),
        action_class=action_class,
        decision=decision,
        automated=automated,
        warrant_id=warrant_id,
        warrant_tier=warrant_tier,
        warrant_valid_until=warrant_valid_until,
        action_value=value,
        value_status=_str(metadata.get("value_status") or ("present" if value is not None else "missing")),
        covered_by_sufficient_warrant=covered,
        coverage_status=coverage_status,
        registered_action_type=registered,
        reasons=reasons,
        evaluated_at=event.occurred_at,
    )


def _compute_wacr(entries: list[ActionWarrantMapEntry], *, duplicate_count: int, scope_domain: str | None) -> WacrMetric:
    notes: list[str] = ["weighted_by_action_value", "automated_actions_only", "current_warrant_validity_rechecked"]
    automated = [entry for entry in entries if entry.automated]
    included = [entry for entry in automated if entry.action_value is not None]
    excluded = [entry for entry in automated if entry.action_value is None]
    covered_value = sum(float(entry.action_value or 0) for entry in included if entry.covered_by_sufficient_warrant)
    total_value = sum(float(entry.action_value or 0) for entry in included)
    denominator_zero = total_value == 0
    ratio = None if denominator_zero else covered_value / total_value
    if excluded:
        notes.append("missing_action_value_excluded")
    if duplicate_count:
        notes.append("duplicate_action_ids_deduplicated_latest_event_used")
    return WacrMetric(
        schema_version="1.0",
        scope_domain=scope_domain,
        weighted_ratio=ratio,
        covered_value=covered_value,
        total_value=total_value,
        covered_action_count=sum(1 for entry in included if entry.covered_by_sufficient_warrant),
        included_action_count=len(included),
        excluded_action_count=len(excluded),
        duplicate_action_count=duplicate_count,
        denominator_zero=denominator_zero,
        value_policy="exclude_missing",
        notes=list(dict.fromkeys(notes)),
    )


def _high_blast_no_warrant(entries: list[ActionWarrantMapEntry]) -> list[HighBlastRiskEntry]:
    risks: list[HighBlastRiskEntry] = []
    for entry in entries:
        if not entry.automated:
            continue
        if str(entry.action_class) not in HIGH_BLAST_CLASSES:
            continue
        if entry.warrant_id is not None and entry.coverage_status != "stale_warrant_expired":
            continue
        reason = "high_blast_automated_without_warrant" if entry.warrant_id is None else "high_blast_automated_with_expired_warrant"
        risks.append(
            HighBlastRiskEntry(
                schema_version="1.0",
                action_id=entry.action_id,
                action_type=entry.action_type,
                action_class=entry.action_class,
                warrant_id=entry.warrant_id,
                reason=reason,
                action_value=entry.action_value,
                evaluated_at=entry.evaluated_at,
            )
        )
    return sorted(risks, key=lambda row: (str(row.action_class), row.action_id), reverse=True)


def _top_denied(entries: list[ActionWarrantMapEntry]) -> list[DeniedActionSummary]:
    grouped: dict[str, list[ActionWarrantMapEntry]] = defaultdict(list)
    for entry in entries:
        if str(entry.decision) == DecisionType.DENY.value:
            grouped[entry.action_type].append(entry)
    rows: list[DeniedActionSummary] = []
    for action_type, items in grouped.items():
        reasons = Counter(reason for item in items for reason in item.reasons)
        rows.append(
            DeniedActionSummary(
                schema_version="1.0",
                action_type=action_type,
                count=len(items),
                total_value=sum(float(item.action_value or 0) for item in items),
                top_reasons=[reason for reason, _ in reasons.most_common(5)],
            )
        )
    return sorted(rows, key=lambda row: (row.count, row.total_value), reverse=True)[:10]


def _top_probe_opportunities(entries: list[ActionWarrantMapEntry], events: list[AuditEvent]) -> list[ProbeOpportunitySummary]:
    grouped: dict[str, list[ActionWarrantMapEntry]] = defaultdict(list)
    for entry in entries:
        if str(entry.decision) == DecisionType.PROBE.value:
            grouped[entry.action_type].append(entry)
    probe_event_counts = Counter(_str(e.metadata.get("action_id")) for e in events if str(e.event_type) == AuditEventType.PROBE_RECOMMENDED.value)
    rows: list[ProbeOpportunitySummary] = []
    for action_type, items in grouped.items():
        suggested = ["cluster_rct_or_shadow_mode"]
        if any(probe_event_counts[item.action_id] for item in items):
            suggested.append("probe_plan_created")
        rows.append(
            ProbeOpportunitySummary(
                schema_version="1.0",
                action_type=action_type,
                count=len(items),
                total_value=sum(float(item.action_value or 0) for item in items),
                suggested_probe_types=suggested,
            )
        )
    return sorted(rows, key=lambda row: (row.count, row.total_value), reverse=True)[:10]


def _report_to_markdown(report: GovernanceDashboardReport) -> str:
    ratio = "N/A" if report.wacr.weighted_ratio is None else f"{report.wacr.weighted_ratio:.3f}"
    lines = [
        "# NOVA-AUTH Governance Dashboard",
        "",
        f"Generated at: {report.generated_at.isoformat()}",
        f"Scope domain: {report.scope_domain or 'all'}",
        "",
        "## WACR",
        f"Weighted ratio: {ratio}",
        f"Covered value: {report.wacr.covered_value:.2f}",
        f"Total value: {report.wacr.total_value:.2f}",
        f"Included automated actions: {report.wacr.included_action_count}",
        f"Excluded automated actions: {report.wacr.excluded_action_count}",
        "",
        "## Risk flags",
        *(f"- {flag}" for flag in report.risk_flags),
        "",
        "## Action-Warrant Map",
        "| action_id | action_type | class | decision | warrant | tier | value | coverage |",
        "|---|---|---:|---|---|---|---:|---|",
    ]
    for row in report.action_warrant_map:
        value = "" if row.action_value is None else f"{row.action_value:.2f}"
        lines.append(
            f"| {row.action_id} | {row.action_type} | {row.action_class} | {row.decision} | "
            f"{row.warrant_id or ''} | {row.warrant_tier or ''} | {value} | {row.coverage_status} |"
        )
    return "\n".join(lines) + "\n"


def _report_to_csv(report: GovernanceDashboardReport) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=[
            "action_id",
            "action_type",
            "domain",
            "action_class",
            "decision",
            "automated",
            "warrant_id",
            "warrant_tier",
            "action_value",
            "value_status",
            "coverage_status",
            "covered_by_sufficient_warrant",
            "registered_action_type",
        ],
    )
    writer.writeheader()
    for row in report.action_warrant_map:
        writer.writerow(
            {
                "action_id": row.action_id,
                "action_type": row.action_type,
                "domain": row.domain,
                "action_class": str(row.action_class),
                "decision": str(row.decision),
                "automated": row.automated,
                "warrant_id": row.warrant_id or "",
                "warrant_tier": str(row.warrant_tier) if row.warrant_tier else "",
                "action_value": "" if row.action_value is None else row.action_value,
                "value_status": row.value_status,
                "coverage_status": row.coverage_status,
                "covered_by_sufficient_warrant": row.covered_by_sufficient_warrant,
                "registered_action_type": row.registered_action_type,
            }
        )
    return buffer.getvalue()


def _required_tier_for_class(action_class: ActionClass) -> EvidenceTier:
    mapping = {
        ActionClass.A0: EvidenceTier.L0,
        ActionClass.A1: EvidenceTier.L1,
        ActionClass.A2: EvidenceTier.L1,
        ActionClass.A3: EvidenceTier.L2,
        ActionClass.A4: EvidenceTier.L3,
        ActionClass.A5: EvidenceTier.L4,
    }
    return mapping[action_class]


def _tier_sufficient(actual: EvidenceTier | None, required: EvidenceTier) -> bool:
    if actual is None:
        return False
    return tier_rank(actual) >= tier_rank(required)


def _split_reasons(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        if not value.strip():
            return []
        delimiter = "|" if "|" in value else ","
        return [item.strip() for item in value.split(delimiter) if item.strip()]
    return [str(value)]


def _str(value: object) -> str:
    if value is None:
        return ""
    return str(value)


def _str_or_none(value: object) -> str | None:
    value_str = _str(value).strip()
    return value_str or None


def _tier_or_none(value: object) -> EvidenceTier | None:
    value_str = _str(value).strip()
    if not value_str:
        return None
    return EvidenceTier(value_str)


def _float_or_none(value: object) -> float | None:
    if value is None or value == "":
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if parsed < 0:
        return None
    return parsed


def _bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() in {"true", "1", "yes"}
    return bool(value)


def _parse_dt(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return _utc(parsed)


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("dashboard timestamp must be timezone-aware")
    return value.astimezone(UTC)


def _service_actor():
    from nova_auth.domain.models import Actor

    return Actor(type="service", id="dashboard_service", roles=["governance_dashboard"])
