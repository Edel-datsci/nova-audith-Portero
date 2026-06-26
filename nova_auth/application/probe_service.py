from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import uuid4

from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.ports import LedgerPort
from nova_auth.domain.enums import (
    AuditEventType,
    DecisionType,
    ExecutionEnvironment,
    ProbeType,
)
from nova_auth.domain.models import (
    ActionManifest,
    Actor,
    AuditEvent,
    ProbePlan,
    ProbeRecommendationRequest,
    ProbeRecommendationResult,
    ProbeTemplateSpec,
    canonical_json,
)

MIN_FEASIBLE_PROBE_BUDGET = 1_000.0
MIN_FEASIBLE_POPULATION_PCT = 0.5
HARD_BLOCK_REASONS = {
    "invalid_signature",
    "revoked_warrant",
    "issuer_not_authorized_for_tier",
    "policy_engine_unavailable",
    "opa_unavailable",
    "synthetic_evidence_not_allowed_in_prod",
    "unknown_action_type",
    "warrant_ref_mismatch",
    "action_warrant_ref_does_not_match_token",
    "direct_executor_call_without_decision_lease",
}


@dataclass
class ProbeEngineService:
    """Template-based probe recommender for blocked/degraded authorization paths.

    MVP deliberately avoids value-of-information optimization. The service returns 1-3
    bounded, instrumentable probe plans or an explicit BLOCK result.
    """

    ledger: LedgerPort
    templates: list[ProbeTemplateSpec] = field(default_factory=lambda: default_probe_templates())

    def recommend(
        self,
        request: ProbeRecommendationRequest,
        *,
        generated_at: datetime | None = None,
        emit_ledger: bool = True,
    ) -> ProbeRecommendationResult:
        now = _utc(generated_at or request.created_at)
        reasons: list[str] = [
            "probe_engine_v0_template_based",
            "no_mathematical_optimality_claimed",
        ]
        hard_block = self._hard_block_reason(request)
        if hard_block is not None:
            result = self._blocked(request, [*reasons, hard_block], now)
            if emit_ledger:
                self._log_result(result, now)
            return result

        selected = self._select_templates(request, reasons)
        plans: list[ProbePlan] = []
        selected_ids: list[str] = []
        for template in selected:
            feasibility_errors = self._template_feasibility_errors(request, template)
            if feasibility_errors:
                reasons.extend(feasibility_errors)
                continue
            plan = self._build_plan(request, template, now, reasons)
            if plan is None:
                continue
            plans.append(plan)
            selected_ids.append(template.template_id)
            if len(plans) >= 3:
                break

        if not plans:
            result = self._blocked(request, [*reasons, "no_feasible_probe_template"], now)
        else:
            result = ProbeRecommendationResult(
                schema_version="1.0",
                source_decision_id=request.source_decision.decision_id,
                action_id=request.action.action_id,
                status="recommended",
                probe_plans=plans,
                reasons=_dedupe(reasons),
                selected_template_ids=_dedupe(selected_ids),
                mathematical_optimality_claimed=False,
                generated_at=now,
            )
        if emit_ledger:
            self._log_result(result, now)
        return result

    @staticmethod
    def _hard_block_reason(request: ProbeRecommendationRequest) -> str | None:
        decision_value = str(request.source_decision.decision)
        if decision_value == DecisionType.ALLOW.value:
            return "decision_already_allowed_no_probe_needed"
        decision_reasons = {str(reason) for reason in request.source_decision.reasons}
        if decision_reasons.intersection(HARD_BLOCK_REASONS):
            return "hard_denial_not_probeable_" + sorted(decision_reasons.intersection(HARD_BLOCK_REASONS))[0]
        if request.action.execution_mode == ExecutionEnvironment.PROD and request.action.parameters.get("synthetic_evidence") is True:
            return "synthetic_prod_probe_blocked"
        if (request.regulated or request.person_impacting) and not request.legal_approval:
            return "no_legal_path_regulated_or_person_impacting_requires_approval"
        if request.assignment_log_required and not request.assignment_log_available:
            return "probe_rejected_assignment_log_required_but_missing"
        if request.holdout_required and request.learning_dataset_ref and request.evaluation_dataset_ref and request.learning_dataset_ref == request.evaluation_dataset_ref:
            return "probe_rejected_learning_and_evaluation_dataset_must_differ"
        if request.max_probe_budget is not None and request.max_probe_budget < MIN_FEASIBLE_PROBE_BUDGET:
            return "probe_budget_below_minimum_safe_cap"
        if request.max_probe_population_pct is not None and request.max_probe_population_pct < MIN_FEASIBLE_POPULATION_PCT:
            return "probe_population_cap_below_minimum_feasible_exposure"
        return None

    def _select_templates(
        self,
        request: ProbeRecommendationRequest,
        reasons: list[str],
    ) -> list[ProbeTemplateSpec]:
        decision_reasons = {str(reason) for reason in request.source_decision.reasons}
        if request.requested_templates:
            requested = {str(item) for item in request.requested_templates}
            selected = [template for template in self.templates if str(template.probe_type) in requested]
            reasons.append("requested_templates_respected_when_safe")
        elif request.high_externality:
            selected = [
                template
                for template in self.templates
                if template.probe_type in {ProbeType.CLUSTER_RCT, ProbeType.GEO_EXPERIMENT, ProbeType.SWITCHBACK, ProbeType.SHADOW_MODE}
            ]
            reasons.append("high_externality_uses_cluster_or_saturation_design_not_individual_ab")
        elif any("scope" in reason for reason in decision_reasons):
            selected = [template for template in self.templates if template.probe_type in {ProbeType.GEO_EXPERIMENT, ProbeType.CLUSTER_RCT, ProbeType.SHADOW_MODE}]
            reasons.append("scope_mismatch_generates_target_scope_probe")
        elif any("sensitivity" in reason or "pretrend" in reason or "pre_trend" in reason for reason in decision_reasons):
            selected = [template for template in self.templates if template.probe_type == ProbeType.DID_PRETRENDS]
            reasons.append("l2_missing_sensitivity_generates_sensitivity_checklist")
        elif any(reason in decision_reasons for reason in {"a4_requires_l3_minimum", "probe_required_to_raise_tier", "warrant_tier_lower_than_required", "no_warrant"}):
            if request.action.scope.population_pct > 5:
                selected = [template for template in self.templates if template.probe_type in {ProbeType.CLUSTER_RCT, ProbeType.HOLDOUT, ProbeType.SHADOW_MODE}]
                reasons.append("tier_insufficient_high_exposure_uses_cluster_or_holdout")
            else:
                selected = [template for template in self.templates if template.probe_type in {ProbeType.AB_TEST, ProbeType.HOLDOUT, ProbeType.SHADOW_MODE}]
                reasons.append("tier_insufficient_low_exposure_uses_ab_or_holdout")
        elif any(reason in decision_reasons for reason in {"action_parameters_exceed_caps", "cap_splitting_detected", "aggregate_budget_exceeds_registered_cap"}):
            selected = [template for template in self.templates if template.probe_type == ProbeType.SHADOW_MODE]
            reasons.append("cap_violation_generates_shadow_or_reduced_scope_probe")
        elif "expired_warrant" in decision_reasons:
            selected = [template for template in self.templates if template.probe_type in {ProbeType.HOLDOUT, ProbeType.SHADOW_MODE}]
            reasons.append("expired_warrant_generates_revalidation_probe")
        else:
            selected = [template for template in self.templates if template.probe_type in {ProbeType.SHADOW_MODE, ProbeType.EXPERT_REVIEW}]
            reasons.append("default_safe_probe_path")

        if request.high_externality:
            filtered = [template for template in selected if template.high_externality_safe or template.probe_type == ProbeType.SHADOW_MODE]
            if len(filtered) != len(selected):
                reasons.append("individual_ab_filtered_for_high_externality")
            selected = filtered
        return selected

    @staticmethod
    def _template_feasibility_errors(request: ProbeRecommendationRequest, template: ProbeTemplateSpec) -> list[str]:
        errors: list[str] = []
        if template.requires_legal_approval and not request.legal_approval:
            errors.append(f"template_{template.template_id}_requires_legal_approval")
        if template.requires_assignment_log and not request.assignment_log_available:
            errors.append("probe_rejected_assignment_log_required_but_missing")
        if template.requires_holdout and request.holdout_required:
            if request.learning_dataset_ref and request.evaluation_dataset_ref and request.learning_dataset_ref == request.evaluation_dataset_ref:
                errors.append("probe_rejected_learning_and_evaluation_dataset_must_differ")
        if request.high_externality and not template.high_externality_safe and template.probe_type == ProbeType.AB_TEST:
            errors.append("probe_rejected_individual_ab_not_safe_for_high_externality")
        return errors

    def _build_plan(
        self,
        request: ProbeRecommendationRequest,
        template: ProbeTemplateSpec,
        now: datetime,
        reasons: list[str],
    ) -> ProbePlan | None:
        action = request.action
        duration = max(template.default_duration_days, min(max(action.scope.horizon_days, 1), 180))
        max_population = template.default_max_population_pct
        if max_population is None:
            max_population = min(action.scope.population_pct, 5.0)
        if request.max_probe_population_pct is not None:
            max_population = min(max_population, request.max_probe_population_pct)
        max_population = min(max_population, action.scope.population_pct)
        budget = _action_budget(action)
        if budget is not None:
            max_budget = min(budget, 10_000.0)
            if request.max_probe_budget is not None:
                max_budget = min(max_budget, request.max_probe_budget)
        else:
            max_budget = request.max_probe_budget

        requirements = [*template.requirements, "pre_registered_probe_plan", "kill_switch", "ledger_assignment_and_exposure_logs"]
        if request.sample_size is not None and request.sample_size < request.min_required_sample_size:
            duration = min(180, max(duration * 2, duration + 7))
            max_population = min(max_population, max(MIN_FEASIBLE_POPULATION_PCT, action.scope.population_pct / 2))
            reasons.append("insufficient_sample_recommend_longer_duration_or_smaller_scope")
            requirements.append("power_or_precision_check_before_launch")
        if max_budget is not None and max_budget < MIN_FEASIBLE_PROBE_BUDGET:
            reasons.append("probe_rejected_planned_budget_below_minimum")
            return None
        if max_population < MIN_FEASIBLE_POPULATION_PCT:
            reasons.append("probe_rejected_planned_population_below_minimum")
            return None

        return ProbePlan(
            schema_version="1.0",
            probe_id=f"prb_{uuid4().hex}",
            source_decision_id=request.source_decision.decision_id,
            action_id=action.action_id,
            probe_type=template.probe_type,
            objective=_objective(request, template),
            scope=action.scope,
            duration_days=duration,
            max_population_pct=max_population,
            max_budget=max_budget,
            requirements=_dedupe(requirements),
            block_reason=None,
            created_at=now,
        )

    def _blocked(self, request: ProbeRecommendationRequest, reasons: list[str], now: datetime) -> ProbeRecommendationResult:
        return ProbeRecommendationResult(
            schema_version="1.0",
            source_decision_id=request.source_decision.decision_id,
            action_id=request.action.action_id,
            status="blocked",
            probe_plans=[],
            reasons=_dedupe([*reasons, "block_not_fake_probe"]),
            selected_template_ids=[],
            mathematical_optimality_claimed=False,
            generated_at=now,
        )

    def _log_result(self, result: ProbeRecommendationResult, now: datetime) -> None:
        self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=AuditEventType.PROBE_RECOMMENDED,
                aggregate_id=result.source_decision_id,
                occurred_at=now,
                actor=Actor(type="service", id="probe_engine_v0", roles=["probe_template_engine"]),
                payload_hash=sha256_text(canonical_json(result)),
                metadata={
                    "action_id": result.action_id,
                    "source_decision_id": result.source_decision_id,
                    "status": result.status,
                    "selected_templates": "|".join(result.selected_template_ids),
                    "probe_count": len(result.probe_plans),
                },
            )
        )


def default_probe_templates() -> list[ProbeTemplateSpec]:
    return [
        ProbeTemplateSpec(
            schema_version="1.0",
            template_id="tpl_ab_individual_v0",
            probe_type=ProbeType.AB_TEST,
            description="Bounded individual A/B test for low-externality internal actions.",
            applicable_reasons=["warrant_tier_lower_than_required", "no_warrant"],
            requirements=["random_assignment", "holdout", "srm_audit", "metric_freeze"],
            default_duration_days=14,
            default_max_population_pct=5,
            requires_assignment_log=True,
            requires_holdout=True,
            high_externality_safe=False,
        ),
        ProbeTemplateSpec(
            schema_version="1.0",
            template_id="tpl_cluster_rct_v0",
            probe_type=ProbeType.CLUSTER_RCT,
            description="Cluster randomized experiment for broad or interference-prone internal actions.",
            applicable_reasons=["a4_requires_l3_minimum", "probe_required_to_raise_tier", "scope_mismatch"],
            requirements=["cluster_assignment", "assignment_log", "holdout", "srm_audit", "interference_notes"],
            default_duration_days=21,
            default_max_population_pct=5,
            requires_assignment_log=True,
            requires_holdout=True,
            high_externality_safe=True,
        ),
        ProbeTemplateSpec(
            schema_version="1.0",
            template_id="tpl_switchback_v0",
            probe_type=ProbeType.SWITCHBACK,
            description="Switchback design for time-varying operational processes.",
            applicable_reasons=["high_externality", "operational_interference"],
            requirements=["time_block_assignment", "carryover_guard", "srm_audit", "holdout_windows"],
            default_duration_days=28,
            default_max_population_pct=10,
            requires_assignment_log=True,
            requires_holdout=True,
            high_externality_safe=True,
        ),
        ProbeTemplateSpec(
            schema_version="1.0",
            template_id="tpl_geo_experiment_v0",
            probe_type=ProbeType.GEO_EXPERIMENT,
            description="Geo/region experiment when target scope differs from existing warrant scope.",
            applicable_reasons=["action_scope_not_subset_of_warrant_scope", "scope_mismatch"],
            requirements=["region_assignment", "pre_period_balance", "holdout_regions", "spillover_check"],
            default_duration_days=28,
            default_max_population_pct=10,
            requires_assignment_log=True,
            requires_holdout=True,
            high_externality_safe=True,
        ),
        ProbeTemplateSpec(
            schema_version="1.0",
            template_id="tpl_holdout_v0",
            probe_type=ProbeType.HOLDOUT,
            description="Stable holdout to validate claimed lift before expanding authority.",
            applicable_reasons=["expired_warrant", "warrant_tier_lower_than_required"],
            requirements=["stable_holdout", "metric_freeze", "exposure_log", "evaluation_dataset_separate"],
            default_duration_days=14,
            default_max_population_pct=5,
            requires_assignment_log=False,
            requires_holdout=True,
            high_externality_safe=False,
        ),
        ProbeTemplateSpec(
            schema_version="1.0",
            template_id="tpl_synthetic_control_v0",
            probe_type=ProbeType.SYNTHETIC_CONTROL,
            description="Synthetic-control path when randomized exposure is not instrumentable.",
            applicable_reasons=["not_randomizable", "scope_mismatch"],
            requirements=["donor_pool_precheck", "pre_period_fit", "placebo_tests", "sensitivity_analysis"],
            default_duration_days=30,
            default_max_population_pct=5,
            requires_assignment_log=False,
            requires_holdout=False,
            high_externality_safe=True,
        ),
        ProbeTemplateSpec(
            schema_version="1.0",
            template_id="tpl_did_pretrends_v0",
            probe_type=ProbeType.DID_PRETRENDS,
            description="DiD checklist with pre-trends, sensitivity and placebo checks.",
            applicable_reasons=["missing_sensitivity", "missing_pretrends", "l2_conditional"],
            requirements=["parallel_trends_check", "pre_trends", "placebo_tests", "sensitivity_analysis", "negative_controls"],
            default_duration_days=14,
            default_max_population_pct=5,
            requires_assignment_log=False,
            requires_holdout=False,
            high_externality_safe=True,
        ),
        ProbeTemplateSpec(
            schema_version="1.0",
            template_id="tpl_shadow_mode_v0",
            probe_type=ProbeType.SHADOW_MODE,
            description="Shadow-mode evaluation when live mutation is not justified.",
            applicable_reasons=["cap_violation", "default", "policy_uncertainty"],
            requirements=["no_live_mutation", "counterfactual_logging", "owner_review", "promotion_gate"],
            default_duration_days=7,
            default_max_population_pct=0.5,
            requires_assignment_log=False,
            requires_holdout=False,
            high_externality_safe=True,
        ),
        ProbeTemplateSpec(
            schema_version="1.0",
            template_id="tpl_manual_expert_review_v0",
            probe_type=ProbeType.EXPERT_REVIEW,
            description="Manual expert review for non-experimentable or legally constrained actions.",
            applicable_reasons=["non_experimentable", "manual_review"],
            requirements=["independent_reviewer", "assumption_contract", "documented_limitations", "expiry_required"],
            default_duration_days=7,
            default_max_population_pct=0.5,
            requires_assignment_log=False,
            requires_holdout=False,
            requires_legal_approval=True,
            high_externality_safe=True,
        ),
    ]


def _objective(request: ProbeRecommendationRequest, template: ProbeTemplateSpec) -> str:
    action = request.action
    target = str(request.target_tier) if request.target_tier is not None else "sufficient tier"
    current = str(request.current_tier) if request.current_tier is not None else "current warrant tier"
    return (
        f"Use {str(template.probe_type)} to move action {action.action_type} from {current} "
        f"toward {target} or reduce blast-radius before execution."
    )


def _action_budget(action: ActionManifest) -> float | None:
    for key in ("budget", "amount", "cost", "spend", "action_value", "value"):
        raw = action.parameters.get(key)
        if isinstance(raw, bool):
            continue
        if isinstance(raw, int | float) and raw >= 0:
            return float(raw)
        if isinstance(raw, str):
            try:
                parsed = float(raw)
            except ValueError:
                continue
            if parsed >= 0:
                return parsed
    return None


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("probe timestamp must be timezone-aware")
    return value.astimezone(UTC)


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(str(value) for value in values if str(value)))
