from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import uuid4

from nova_auth.application.ports import ActionRegistryPort, LedgerPort
from nova_auth.domain.enums import (
    ActionClass,
    AuditEventType,
    AutonomyLevel,
    BlastLevel,
    EnforcementMode,
    EvidenceTier,
    ExecutionEnvironment,
    Reversibility,
)
from nova_auth.domain.models import (
    ActionClassificationRequest,
    ActionManifest,
    ActionTypeRecord,
    ActionTypeRegistration,
    Actor,
    AuditEvent,
    BlastClassificationResult,
    BlastDimensionAssessment,
    WarrantCaps,
    canonical_json,
)

BLAST_DIMENSIONS = (
    "money",
    "reversibility",
    "automation",
    "population",
    "regulation",
    "privileges",
    "externality",
    "frequency",
)

LEVEL_RANK = {BlastLevel.LOW.value: 0, BlastLevel.MEDIUM.value: 1, BlastLevel.HIGH.value: 2}
CLASS_REQUIRED_TIER = {
    ActionClass.A0.value: EvidenceTier.L0,
    ActionClass.A1.value: EvidenceTier.L1,
    ActionClass.A2.value: EvidenceTier.L1,
    ActionClass.A3.value: EvidenceTier.L2,
    ActionClass.A4.value: EvidenceTier.L3,
    ActionClass.A5.value: EvidenceTier.L4,
}
READ_ONLY_PREFIXES = ("view_", "export_", "run_probe_simulation")
RECOMMENDATION_PREFIXES = ("recommend_", "generate_", "send_exec_", "request_owner_review")
HIGH_PRIVILEGE_TOKENS = (
    "credit",
    "payment",
    "price",
    "pricing",
    "discount",
    "block",
    "personal",
    "sensitive",
    "customer",
    "contact",
    "inventory",
    "campaign",
    "order",
    "person",
)
OUTSIDE_MVP_ACTION_TOKENS = (
    "price",
    "pricing",
    "discount",
    "customer",
    "contact_customer",
    "email_customer",
    "customer_tier",
    "inventory",
    "campaign",
    "order",
)
MVP_ACTION_TYPE_ALLOWLIST = frozenset(
    (
        "view_dashboard",
        "publish_report_snapshot",
        "generate_metric_alert",
        "send_exec_summary",
        "recommend_ops_investigation",
        "create_ops_ticket",
        "create_sales_followup_task",
        "annotate_dashboard",
        "freeze_metric_definition",
        "request_owner_review",
        "recommend_supplier_review",
        "recommend_capacity_rebalance",
        "run_probe_simulation",
        "schedule_probe_plan",
        "update_forecast_mock",
        "auto_create_escalation_batch",
        "auto_prioritize_work_queue_mock",
        "export_governance_report",
        "send_webhook_notification",
    )
)
MUTATING_PREFIXES = ("create_", "update_", "freeze_", "annotate_", "schedule_", "auto_")


class ActionRegistryError(RuntimeError):
    """Action registry policy violation."""


@dataclass
class ActionRegistryService:
    registry: ActionRegistryPort
    ledger: LedgerPort
    aggregate_budgets: dict[str, float] = field(default_factory=dict)
    aggregate_idempotency: dict[str, tuple[str, float]] = field(default_factory=dict)

    def load_default_taxonomy(self) -> None:
        for registration in default_action_taxonomy():
            if self.registry.get(registration.action_type) is None:
                self.register_type(registration, emit_ledger=False)

    def register_type(
        self,
        registration: ActionTypeRegistration,
        *,
        registered_at: datetime | None = None,
        emit_ledger: bool = True,
    ) -> ActionTypeRecord:
        now = _utc(registered_at)
        if not registration.owner:
            raise ActionRegistryError("action_without_owner_rejected")
        content_hash = sha256_text(canonical_json(registration))
        record = ActionTypeRecord(
            schema_version="1.0",
            registration=registration,
            content_hash=content_hash,
            registered_at=now,
        )
        saved = self.registry.save(record)
        if emit_ledger:
            self.ledger.append(
                AuditEvent(
                    schema_version="1.0",
                    event_id=f"evt_{uuid4().hex}",
                    event_type=AuditEventType.ACTION_TYPE_REGISTERED,
                    aggregate_id=registration.action_type,
                    occurred_at=now,
                    actor=Actor(type="service", id="action_registry_service", roles=["registry"]),
                    payload_hash=content_hash,
                    metadata={"domain": registration.domain, "owner": registration.owner},
                )
            )
        return saved

    def get_type(self, action_type: str) -> ActionTypeRecord | None:
        return self.registry.get(action_type)

    def list_types(self) -> list[ActionTypeRecord]:
        return self.registry.list()

    def classify_action(
        self,
        request: ActionClassificationRequest,
        *,
        classified_at: datetime | None = None,
    ) -> BlastClassificationResult:
        now = _utc(classified_at)
        action = request.action
        record = self.registry.get(action.action_type)
        registration = record.registration if record is not None else None
        reasons: list[str] = ["deterministic_blast_classifier_v0"]
        obligations: list[str] = ["log_action_classification"]
        policy_actions: list[str] = []

        if request.self_declared_action_class is not None:
            reasons.append("self_declared_action_class_ignored_classifier_is_authoritative")
        if _is_outside_mvp_action_type(action.action_type, registered=record is not None):
            reasons.append("outside_mvp_action_type_default_deny")
            obligations.append("do_not_execute")
            policy_actions.append("deny_outside_mvp_action")

        if registration is None:
            reasons.append("unknown_action_type_default_high")
            baseline = {dimension: BlastLevel.HIGH for dimension in BLAST_DIMENSIONS}
        else:
            baseline = {dimension: BlastLevel(str(level)) for dimension, level in registration.blast_dimensions.items()}
            if action.domain != registration.domain:
                reasons.append("action_domain_mismatch_with_registry_default_high")
                baseline = {dimension: BlastLevel.HIGH for dimension in BLAST_DIMENSIONS}

        assessments = [
            _assess_money(action, baseline),
            _assess_reversibility(action, baseline),
            _assess_automation(action, baseline),
            _assess_population(action, baseline),
            _assess_regulation(registration, baseline),
            _assess_privileges(action, registration, baseline),
            _assess_externality(registration, baseline),
            _assess_frequency(action, registration, baseline),
        ]

        aggregate_budget = self._record_and_check_aggregate_budget(action, registration, reasons)
        if aggregate_budget is not None:
            reasons.append(f"aggregate_budget={aggregate_budget:g}")
        if "aggregate_budget_exceeds_registered_cap" in reasons or "aggregate_budget_exceeds_high_threshold" in reasons:
            assessments.append(_assessment("money", BlastLevel.HIGH, "aggregate_cap_splitting_risk"))

        blast_radius = _max_level([a.level for a in assessments])
        action_class = _derive_action_class(action, registration, blast_radius, assessments, reasons)

        if request.domain_mode == EnforcementMode.OBSERVE and action.execution_mode == ExecutionEnvironment.PROD and _class_rank(action_class) >= 3:
            reasons.append("prod_execution_not_permitted_in_observe_mode")
            obligations.append("degrade_or_block_before_execution")
            policy_actions.append("degrade_to_shadow_mode")
        if registration is not None and not registration.requires_pep and _class_rank(action_class) >= 2:
            reasons.append("write_without_pep_default_deny")
            obligations.append("register_pep_before_execution")
            policy_actions.append("deny_until_pep_configured")

        required_tier = CLASS_REQUIRED_TIER[str(action_class)]
        result = BlastClassificationResult(
            schema_version="1.0",
            action_id=action.action_id,
            action_type=action.action_type,
            action_class=action_class,
            blast_radius=blast_radius,
            required_tier=required_tier,
            dimension_assessments=assessments,
            reasons=_dedupe(reasons),
            obligations=_dedupe(obligations),
            policy_actions=_dedupe(policy_actions),
            registered_action_type=record is not None,
            aggregate_budget=aggregate_budget,
            deterministic=True,
            classified_at=now,
        )
        self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=AuditEventType.ACTION_CLASSIFIED,
                aggregate_id=action.action_id,
                occurred_at=now,
                actor=Actor(type="service", id="blast_classifier_service", roles=["classifier"]),
                payload_hash=sha256_text(canonical_json(result)),
                metadata={"action_type": action.action_type, "action_class": str(action_class)},
            )
        )
        return result

    def _record_and_check_aggregate_budget(
        self,
        action: ActionManifest,
        registration: ActionTypeRegistration | None,
        reasons: list[str],
    ) -> float | None:
        budget = _extract_money_value(action)
        if budget is None:
            return None
        key = _aggregate_key(action)
        idem = action.idempotency_key
        if idem in self.aggregate_idempotency:
            stored_key, _stored_budget = self.aggregate_idempotency[idem]
            return self.aggregate_budgets.get(stored_key, 0.0)
        aggregate = self.aggregate_budgets.get(key, 0.0) + budget
        self.aggregate_budgets[key] = aggregate
        self.aggregate_idempotency[idem] = (key, budget)
        cap = registration.caps.max_budget if registration is not None and registration.caps is not None else None
        if cap is not None and aggregate > cap:
            reasons.append("aggregate_budget_exceeds_registered_cap")
        elif aggregate > 500_000:
            reasons.append("aggregate_budget_exceeds_high_threshold")
        return aggregate


def default_action_taxonomy() -> list[ActionTypeRegistration]:
    low = BlastLevel.LOW
    med = BlastLevel.MEDIUM
    high = BlastLevel.HIGH
    l0 = EvidenceTier.L0
    l1 = EvidenceTier.L1
    l2 = EvidenceTier.L2
    obs = EnforcementMode.OBSERVE
    warn = EnforcementMode.WARN
    deny = EnforcementMode.DENY

    def reg(
        action_type: str,
        *,
        dims: dict[str, BlastLevel],
        tier: EvidenceTier,
        caps: WarrantCaps | None = None,
        modes: list[EnforcementMode] | None = None,
        required_fields: list[str] | None = None,
        regulated: bool = False,
        person_impacting: bool = False,
    ) -> ActionTypeRegistration:
        return ActionTypeRegistration(
            schema_version="1.0",
            action_type=action_type,
            domain="internal_bi_reporting_ops_sales",
            executor="mock_executor",
            owner="bi_governance_owner",
            blast_dimensions=dims,
            required_tier_default=tier,
            allowed_modes=modes or [obs, warn, deny],
            caps=caps,
            required_fields=required_fields or [],
            reversibility_plan="Rollback is a no-op or compensating internal record deletion in the mock executor.",
            emergency_override_policy="Break-glass requires governance owner reason, expiry, and ledger event.",
            requires_pep=True,
            regulated=regulated,
            person_impacting=person_impacting,
        )

    low_dims = dict.fromkeys(BLAST_DIMENSIONS, low)
    alert_dims = {**low_dims, "privileges": low, "externality": low, "frequency": med}
    human_write_dims = {**low_dims, "privileges": med, "reversibility": med, "automation": med}
    auto_dims = {**human_write_dims, "automation": high, "frequency": med, "money": med, "population": med}
    return [
        reg("view_dashboard", dims=low_dims, tier=l0, required_fields=["dashboard_id"]),
        reg("publish_report_snapshot", dims={**low_dims, "externality": med}, tier=l1),
        reg("generate_metric_alert", dims=alert_dims, tier=l1, required_fields=["metric", "threshold"]),
        reg("send_exec_summary", dims=alert_dims, tier=l1),
        reg("recommend_ops_investigation", dims=low_dims, tier=l1),
        reg("create_ops_ticket", dims=human_write_dims, tier=l1, caps=WarrantCaps(max_population_pct=20, max_budget=50_000)),
        reg("create_sales_followup_task", dims=human_write_dims, tier=l1, caps=WarrantCaps(max_population_pct=20, max_budget=50_000)),
        reg("annotate_dashboard", dims=human_write_dims, tier=l1),
        reg("freeze_metric_definition", dims={**human_write_dims, "externality": med}, tier=l1),
        reg("request_owner_review", dims=low_dims, tier=l1),
        reg("recommend_supplier_review", dims={**low_dims, "externality": med}, tier=l1),
        reg("recommend_capacity_rebalance", dims={**low_dims, "externality": med}, tier=l1),
        reg("run_probe_simulation", dims=low_dims, tier=l0),
        reg("schedule_probe_plan", dims=human_write_dims, tier=l1, caps=WarrantCaps(max_population_pct=10, max_budget=25_000)),
        reg("update_forecast_mock", dims=human_write_dims, tier=l1, caps=WarrantCaps(max_population_pct=20, max_budget=100_000)),
        reg("auto_create_escalation_batch", dims=auto_dims, tier=l2, caps=WarrantCaps(max_population_pct=20, max_budget=100_000)),
        reg("auto_prioritize_work_queue_mock", dims=auto_dims, tier=l2, caps=WarrantCaps(max_population_pct=20, max_budget=100_000)),
        reg("export_governance_report", dims=low_dims, tier=l0),
        # 41A connector: outbound signed webhook notification. Notify-only, low blast,
        # behind PEP; the SignedWebhookExecutor still enforces lease + egress + HMAC.
        reg(
            "send_webhook_notification",
            dims={**alert_dims, "externality": med},
            tier=l1,
            caps=WarrantCaps(max_population_pct=20, max_budget=0),
            required_fields=["connector_id", "webhook_url"],
        ),
    ]


def _assess_money(action: ActionManifest, baseline: dict[str, BlastLevel]) -> BlastDimensionAssessment:
    budget = _extract_money_value(action)
    if budget is None:
        level = baseline.get("money", BlastLevel.HIGH)
        return _assessment("money", level, "money_from_registry_default" if level != BlastLevel.HIGH else "money_unknown_default_high")
    if budget < 10_000:
        return _assessment("money", BlastLevel.LOW, "money_lt_10000")
    if budget <= 500_000:
        return _assessment("money", BlastLevel.MEDIUM, "money_10000_to_500000")
    return _assessment("money", BlastLevel.HIGH, "money_gt_500000")


def _assess_reversibility(action: ActionManifest, baseline: dict[str, BlastLevel]) -> BlastDimensionAssessment:
    value = str(action.reversibility)
    if value == Reversibility.ROLLBACK_IMMEDIATE.value:
        return _assessment("reversibility", BlastLevel.LOW, "rollback_immediate")
    if value == Reversibility.REVERSIBLE_WITH_COST.value:
        return _assessment("reversibility", BlastLevel.MEDIUM, "reversible_with_cost")
    if value == Reversibility.IRREVERSIBLE.value:
        return _assessment("reversibility", BlastLevel.HIGH, "irreversible_default_high")
    return _assessment("reversibility", BlastLevel.HIGH, "reversibility_unknown_default_high")


def _assess_automation(action: ActionManifest, baseline: dict[str, BlastLevel]) -> BlastDimensionAssessment:
    value = str(action.autonomy)
    if value == AutonomyLevel.HUMAN_DECIDES.value:
        return _assessment("automation", BlastLevel.LOW, "human_decides")
    if value == AutonomyLevel.HUMAN_APPROVES.value:
        return _assessment("automation", BlastLevel.MEDIUM, "human_approves")
    if value == AutonomyLevel.FULLY_AUTOMATED.value:
        baseline_level = baseline.get("automation", BlastLevel.HIGH)
        level = _max_level([baseline_level, BlastLevel.MEDIUM])
        return _assessment("automation", level, "fully_automated_with_registry_floor")
    return _assessment("automation", BlastLevel.HIGH, "automation_unknown_default_high")


def _assess_population(action: ActionManifest, baseline: dict[str, BlastLevel]) -> BlastDimensionAssessment:
    population = action.scope.population_pct
    if population < 1:
        return _assessment("population", BlastLevel.LOW, "population_lt_1pct")
    if population <= 20:
        return _assessment("population", BlastLevel.MEDIUM, "population_1_to_20pct")
    return _assessment("population", BlastLevel.HIGH, "population_gt_20pct")


def _assess_regulation(
    registration: ActionTypeRegistration | None,
    baseline: dict[str, BlastLevel],
) -> BlastDimensionAssessment:
    if registration is None:
        return _assessment("regulation", BlastLevel.HIGH, "regulation_unknown_default_high")
    if registration.person_impacting:
        return _assessment("regulation", BlastLevel.HIGH, "person_impacting_default_high")
    if registration.regulated:
        return _assessment("regulation", BlastLevel.HIGH, "regulated_default_high")
    return _assessment("regulation", baseline.get("regulation", BlastLevel.LOW), "registry_regulation_profile")


def _assess_privileges(
    action: ActionManifest,
    registration: ActionTypeRegistration | None,
    baseline: dict[str, BlastLevel],
) -> BlastDimensionAssessment:
    if any(token in action.action_type.lower() for token in HIGH_PRIVILEGE_TOKENS):
        return _assessment("privileges", BlastLevel.HIGH, "high_privilege_action_token")
    if action.action_type.startswith(MUTATING_PREFIXES):
        return _assessment("privileges", BlastLevel.MEDIUM, "limited_write_action")
    return _assessment("privileges", baseline.get("privileges", BlastLevel.HIGH), "registry_privilege_profile")


def _is_outside_mvp_action_type(action_type: str, *, registered: bool) -> bool:
    if action_type in MVP_ACTION_TYPE_ALLOWLIST:
        return False
    if registered:
        return True
    normalized = action_type.lower()
    return any(token in normalized for token in OUTSIDE_MVP_ACTION_TOKENS)


def _assess_externality(
    registration: ActionTypeRegistration | None,
    baseline: dict[str, BlastLevel],
) -> BlastDimensionAssessment:
    if registration is None:
        return _assessment("externality", BlastLevel.HIGH, "externality_unknown_default_high")
    return _assessment("externality", baseline.get("externality", BlastLevel.HIGH), "registry_externality_profile")


def _assess_frequency(
    action: ActionManifest,
    registration: ActionTypeRegistration | None,
    baseline: dict[str, BlastLevel],
) -> BlastDimensionAssessment:
    raw_frequency = action.parameters.get("frequency")
    if isinstance(raw_frequency, str):
        normalized = raw_frequency.strip().lower().replace("-", "_")
        if normalized in {"real_time", "realtime", "high_frequency"}:
            return _assessment("frequency", BlastLevel.HIGH, "real_time_or_high_frequency")
        if normalized in {"recurrent", "daily", "hourly", "batch"}:
            return _assessment("frequency", BlastLevel.MEDIUM, "recurrent_or_batch")
        if normalized in {"one_off", "once", "manual"}:
            return _assessment("frequency", BlastLevel.LOW, "one_off")
    if registration is None:
        return _assessment("frequency", BlastLevel.HIGH, "frequency_unknown_default_high")
    return _assessment("frequency", baseline.get("frequency", BlastLevel.HIGH), "registry_frequency_profile")


def _derive_action_class(
    action: ActionManifest,
    registration: ActionTypeRegistration | None,
    blast_radius: BlastLevel,
    assessments: list[BlastDimensionAssessment],
    reasons: list[str],
) -> ActionClass:
    if registration is None:
        reasons.append("unknown_action_type_requires_a5_until_registered")
        return ActionClass.A5
    assessment_map = {a.dimension: a.level for a in assessments}
    if assessment_map.get("regulation") == BlastLevel.HIGH:
        reasons.append("critical_regulated_or_person_impacting_requires_a5")
        return ActionClass.A5
    if assessment_map.get("reversibility") == BlastLevel.HIGH and str(action.autonomy) == AutonomyLevel.FULLY_AUTOMATED.value:
        reasons.append("irreversible_fully_automated_requires_a5")
        return ActionClass.A5
    if blast_radius == BlastLevel.HIGH:
        reasons.append("high_blast_radius_requires_a4_or_above")
        return ActionClass.A4
    if blast_radius == BlastLevel.MEDIUM:
        if str(action.autonomy) == AutonomyLevel.FULLY_AUTOMATED.value:
            reasons.append("bounded_automation_medium_blast_requires_a3")
            return ActionClass.A3
        reasons.append("limited_reversible_human_loop_requires_a2")
        return ActionClass.A2
    if action.action_type.startswith(READ_ONLY_PREFIXES):
        reasons.append("read_only_or_simulation_action_a0")
        return ActionClass.A0
    if action.action_type.startswith(RECOMMENDATION_PREFIXES):
        reasons.append("recommendation_or_alert_action_a1")
        return ActionClass.A1
    reasons.append("low_blast_formal_action_a1")
    return ActionClass.A1


def _extract_money_value(action: ActionManifest) -> float | None:
    for key in ("budget", "amount", "cost", "spend", "value"):
        value = action.parameters.get(key)
        if isinstance(value, int | float):
            return float(value)
    return None


def _aggregate_key(action: ActionManifest) -> str:
    warrant_key = action.warrant_refs[0] if action.warrant_refs else "no_warrant"
    return "|".join([action.requested_by.id, action.domain, action.action_type, warrant_key])


def _max_level(levels: list[BlastLevel | str]) -> BlastLevel:
    max_value = max((str(level) for level in levels), key=lambda level: LEVEL_RANK[level])
    return BlastLevel(max_value)


def _class_rank(action_class: ActionClass | str) -> int:
    return int(str(action_class)[1])


def _assessment(dimension: str, level: BlastLevel, reason: str) -> BlastDimensionAssessment:
    return BlastDimensionAssessment(dimension=dimension, level=level, reason=reason)


def sha256_text(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("classified_at must be timezone-aware")
    return value.astimezone(UTC)


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))
