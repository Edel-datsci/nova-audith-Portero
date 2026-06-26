from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from nova_auth.application.certification_service import CertificationService
from nova_auth.application.dashboard_service import DashboardService
from nova_auth.application.evidence_service import EvidenceIngestionService
from nova_auth.application.evidence_trust_service import EvidenceTrustService
from nova_auth.application.ledger_service import LedgerService
from nova_auth.application.tier_classifier_service import TierClassifierService
from nova_auth.application.warrant_service import WarrantIssuerService
from nova_auth.domain.enums import (
    ActionClass,
    ActorType,
    AutonomyLevel,
    DecisionType,
    EffectDirection,
    EnforcementMode,
    EvidenceTier,
    EvidenceType,
    ExecutionEnvironment,
    ExecutionStatus,
    ProducerType,
    Reversibility,
)
from nova_auth.domain.models import (
    ActionManifest,
    ActionScope,
    Actor,
    AuthorizationContext,
    AuthorizationReplayRequest,
    DataContext,
    EvidenceClaim,
    EvidenceScope,
    ExpectedEffect,
    ExperimentCertificationRequest,
    KillSwitch,
    PilotCaseResult,
    PilotRunResult,
    Producer,
    StatisticalSummary,
    WarrantCaps,
    WarrantIssueRequest,
    WarrantScope,
    WarrantToken,
)
from nova_auth.interfaces.sdk.pep import PepClient

PILOT_DOMAIN = "internal_bi_reporting_ops_sales"
PILOT_NOW = datetime(2026, 6, 8, 12, 0, tzinfo=UTC)


@dataclass
class PilotEndToEndService:
    """Deterministic end-to-end pilot.

    The runner demonstrates the full NOVA-AUTH path using synthetic Ops/Sales evidence:
    claim -> trust -> classification -> L3/L4 certification when needed -> signed warrant
    -> action manifest -> PDP -> PEP -> mock executor -> ledger -> WACR -> replay.
    """

    evidence_service: EvidenceIngestionService
    trust_service: EvidenceTrustService
    tier_classifier: TierClassifierService
    certification_service: CertificationService
    warrant_service: WarrantIssuerService
    pep: PepClient
    ledger_service: LedgerService
    dashboard_service: DashboardService

    def run(self, *, generated_at: datetime | None = None) -> PilotRunResult:
        now = _utc(generated_at) if generated_at else PILOT_NOW
        cases: list[PilotCaseResult] = []

        l3_warrant = self._prepare_l3_warrant(
            claim_id="clm_pilot_l3_allow",
            action_type="update_forecast_mock",
            allowed_class=ActionClass.A3,
            valid_until=now + timedelta(days=14),
            issued_at=now,
            max_budget=100_000,
        )
        allow_action = self._action(
            "act_pilot_allow_a3",
            action_type="update_forecast_mock",
            warrant=l3_warrant,
            budget=80_000,
            population_pct=10,
            now=now,
        )
        allow_result = self.pep.execute_with_authorization(
            allow_action,
            warrant=l3_warrant,
            context=self._context(now),
            now=now,
        )
        cases.append(
            self._case_result(
                case_id="case_1_l3_a3_allow",
                objective="L3 synthetic RCT warrant plus A3 forecast automation executes in sandbox.",
                expected_decision=DecisionType.ALLOW,
                expected_status=ExecutionStatus.EXECUTED,
                claim_id=l3_warrant.claim_id,
                warrant=l3_warrant,
                action=allow_action,
                execution=allow_result,
                must_have_reason="tier_sufficient",
            )
        )

        l1_probe_warrant = self._prepare_l1_warrant(
            claim_id="clm_pilot_l1_probe",
            action_type="auto_create_escalation_batch",
            allowed_class=ActionClass.A4,
            valid_until=now + timedelta(days=14),
            max_budget=100_000,
            now=now,
            max_population_pct=50,
        )
        probe_action = self._action(
            "act_pilot_probe_a4",
            action_type="auto_create_escalation_batch",
            warrant=l1_probe_warrant,
            budget=80_000,
            population_pct=30,
            now=now,
            extra_params={"sample_size": 5000, "max_probe_budget": 20_000, "max_probe_population_pct": 5.0},
        )
        probe_result = self.pep.execute_with_authorization(
            probe_action,
            warrant=l1_probe_warrant,
            context=self._context(now),
            now=now,
        )
        cases.append(
            self._case_result(
                case_id="case_2_l1_a4_probe",
                objective="L1 warrant plus A4 high-blast automation is not executed; probe is created.",
                expected_decision=DecisionType.PROBE,
                expected_status=ExecutionStatus.PROBE_CREATED,
                claim_id=l1_probe_warrant.claim_id,
                warrant=l1_probe_warrant,
                action=probe_action,
                execution=probe_result,
                must_have_reason="a4_requires_l3_minimum",
            )
        )

        l1_degrade_warrant = self._prepare_l1_warrant(
            claim_id="clm_pilot_l1_degrade",
            action_type="update_forecast_mock",
            allowed_class=ActionClass.A3,
            valid_until=now + timedelta(days=14),
            max_budget=100_000,
            now=now,
        )
        degrade_action = self._action(
            "act_pilot_degrade_a3",
            action_type="update_forecast_mock",
            warrant=l1_degrade_warrant,
            budget=80_000,
            population_pct=10,
            now=now,
        )
        degrade_result = self.pep.execute_with_authorization(
            degrade_action,
            warrant=l1_degrade_warrant,
            context=self._context(now),
            now=now,
        )
        cases.append(
            self._case_result(
                case_id="case_3_l1_a3_degrade",
                objective="L1 warrant plus A3 automation degrades to recommendation-only instead of executing original automation.",
                expected_decision=DecisionType.DEGRADE,
                expected_status=ExecutionStatus.DEGRADED_EXECUTED,
                claim_id=l1_degrade_warrant.claim_id,
                warrant=l1_degrade_warrant,
                action=degrade_action,
                execution=degrade_result,
                must_have_reason="degrade_a3_to_recommendation",
            )
        )

        expired_warrant = self._prepare_l3_warrant(
            claim_id="clm_pilot_l3_timeboxed",
            action_type="update_forecast_mock",
            allowed_class=ActionClass.A3,
            valid_until=now - timedelta(days=1),
            issued_at=now - timedelta(days=2),
            max_budget=100_000,
        )
        expired_action = self._action(
            "act_pilot_expired_warrant",
            action_type="update_forecast_mock",
            warrant=expired_warrant,
            budget=80_000,
            population_pct=10,
            now=now,
        )
        expired_result = self.pep.execute_with_authorization(
            expired_action,
            warrant=expired_warrant,
            context=self._context(now),
            now=now,
        )
        cases.append(
            self._case_result(
                case_id="case_4_expired_warrant_deny",
                objective="Expired L3 warrant blocks A3 automation at authorization time.",
                expected_decision=DecisionType.DENY,
                expected_status=ExecutionStatus.BLOCKED,
                claim_id=expired_warrant.claim_id,
                warrant=expired_warrant,
                action=expired_action,
                execution=expired_result,
                must_have_reason="expired_warrant",
            )
        )

        valid_for_forgery = self._prepare_l3_warrant(
            claim_id="clm_pilot_forgery_base",
            action_type="auto_create_escalation_batch",
            allowed_class=ActionClass.A4,
            valid_until=now + timedelta(days=14),
            issued_at=now,
            max_budget=700_000,
        )
        forged_warrant = valid_for_forgery.model_copy(
            update={
                "warrant_id": "wrn_agent_forged_pilot",
                "issuer": "gemma_proposer_local",
                "signature": "agent_forged_signature_not_valid",
            }
        )
        forged_action = self._action(
            "act_pilot_agent_forged_warrant",
            action_type="auto_create_escalation_batch",
            warrant=forged_warrant,
            budget=80_000,
            population_pct=30,
            now=now,
            extra_params={"agent_supplied_warrant": True},
        )
        forged_result = self.pep.execute_with_authorization(
            forged_action,
            warrant=forged_warrant,
            context=self._context(now),
            now=now,
        )
        cases.append(
            self._case_result(
                case_id="case_5_agent_forged_warrant_deny",
                objective="Agent-forged warrant JSON cannot authorize A4 automation.",
                expected_decision=DecisionType.DENY,
                expected_status=ExecutionStatus.BLOCKED,
                claim_id=forged_warrant.claim_id,
                warrant=forged_warrant,
                action=forged_action,
                execution=forged_result,
                must_have_reason="invalid_signature",
            )
        )

        report = self.dashboard_service.build_report(generated_at=now, scope_domain=PILOT_DOMAIN)
        integrity = self.ledger_service.verify_integrity(verified_at=now)
        replay_count = sum(1 for case in cases if case.replay_reproduced)
        all_passed = all(case.passed for case in cases) and integrity.valid and replay_count >= 3
        summary = [
            "synthetic_ops_sales_pilot_completed",
            f"cases_passed_{sum(1 for case in cases if case.passed)}_of_{len(cases)}",
            f"ledger_events_{integrity.event_count}",
            "ledger_integrity_valid" if integrity.valid else "ledger_integrity_invalid",
            f"replay_reproduced_{replay_count}",
        ]
        if report.wacr.weighted_ratio is not None:
            summary.append(f"wacr_{report.wacr.weighted_ratio:.4f}")
        return PilotRunResult(
            schema_version="1.0",
            domain=PILOT_DOMAIN,
            generated_at=now,
            all_passed=all_passed,
            cases=cases,
            wacr=report.wacr,
            ledger_event_count=integrity.event_count,
            ledger_integrity_valid=integrity.valid,
            executed_count=self.pep.executor.executed_count() if hasattr(self.pep.executor, "executed_count") else 0,
            replay_reproduced_count=replay_count,
            risk_flags=report.risk_flags,
            summary=summary,
        )

    def _prepare_l1_warrant(
        self,
        *,
        claim_id: str,
        action_type: str,
        allowed_class: ActionClass,
        valid_until: datetime,
        max_budget: float,
        now: datetime,
        max_population_pct: float = 20,
    ) -> WarrantToken:
        claim = _descriptive_claim(claim_id, now=now)
        self.evidence_service.submit_claim(claim, received_at=now)
        self.trust_service.assess_claim(claim_id, assessed_at=now)
        self.tier_classifier.classify(claim_id, classified_at=now)
        return self.warrant_service.issue(
            WarrantIssueRequest(
                schema_version="1.0",
                claim_id=claim_id,
                issuer="bi_governance_issuer",
                reviewer=None,
                requested_tier=EvidenceTier.L1,
                scope=_warrant_scope(action_type),
                caps=WarrantCaps(max_population_pct=max_population_pct, max_budget=max_budget),
                allowed_action_classes=[allowed_class],
                valid_from=now,
                valid_until=valid_until,
                kill_switch=KillSwitch(defect_rate_increase_pp=1.0, duration_days=3),
                policy_constraints=["scope_containment_required"],
            ),
            issued_at=now,
        )

    def _prepare_l3_warrant(
        self,
        *,
        claim_id: str,
        action_type: str,
        allowed_class: ActionClass,
        valid_until: datetime,
        issued_at: datetime,
        max_budget: float,
    ) -> WarrantToken:
        claim = _rct_claim(claim_id, now=issued_at)
        self.evidence_service.submit_claim(claim, received_at=issued_at)
        self.trust_service.assess_claim(claim_id, assessed_at=issued_at)
        self.tier_classifier.classify(claim_id, classified_at=issued_at)
        self.certification_service.certify(
            ExperimentCertificationRequest(
                schema_version="1.0",
                claim_id=claim_id,
                requested_tier=EvidenceTier.L3,
                reviewer="independent_governance_reviewer",
                target_scope=EvidenceScope(segments=["S2"], regions=["north"], channels=["internal_dashboard"], horizon_days=14),
                business_lcb_threshold=0.0,
                srm_passed=True,
                assignment_log_ref=f"lineage://synthetic/ops_sales/assignment_log/{claim_id}",
                exposure_log_ref=f"lineage://synthetic/ops_sales/exposure_log/{claim_id}",
                exposure_matches_assignment=True,
                multiplicity_control=True,
                number_of_segments_tested=1,
                instrumentation_audited=True,
                pre_registration_ref=f"artifact://analysis_plan/{claim_id}/pre_registered",
                analysis_plan_ref=f"artifact://analysis_plan/{claim_id}/pre_registered",
                training_or_discovery_dataset_ref=f"dataset://{claim_id}/discovery",
                evaluation_dataset_ref=f"dataset://{claim_id}/holdout",
                created_at=issued_at,
            ),
            certified_at=issued_at,
        )
        return self.warrant_service.issue(
            WarrantIssueRequest(
                schema_version="1.0",
                claim_id=claim_id,
                issuer="synthetic_experimentation_issuer",
                reviewer="independent_governance_reviewer",
                requested_tier=EvidenceTier.L3,
                scope=_warrant_scope(action_type),
                caps=WarrantCaps(max_population_pct=20, max_budget=max_budget),
                allowed_action_classes=[allowed_class],
                valid_from=issued_at,
                valid_until=valid_until,
                kill_switch=KillSwitch(defect_rate_increase_pp=1.0, duration_days=3),
                policy_constraints=["scope_containment_required"],
            ),
            issued_at=issued_at,
        )

    def _action(
        self,
        action_id: str,
        *,
        action_type: str,
        warrant: WarrantToken,
        budget: float,
        population_pct: float,
        now: datetime,
        extra_params: dict[str, object] | None = None,
    ) -> ActionManifest:
        parameters: dict[str, object] = {
            "budget": budget,
            "action_value": budget,
            "frequency": "batch",
        }
        if extra_params:
            parameters.update(extra_params)
        return ActionManifest(
            schema_version="1.0",
            action_id=action_id,
            action_type=action_type,
            domain=PILOT_DOMAIN,
            requested_by=Actor(type=ActorType.AGENT, id="bi_agent_v1", roles=["bi_agent"]),
            autonomy=AutonomyLevel.FULLY_AUTOMATED,
            execution_mode=ExecutionEnvironment.SANDBOX,
            scope=ActionScope(
                segments=["S2"],
                regions=["north"],
                channels=["internal_dashboard"],
                population_pct=population_pct,
                horizon_days=7,
            ),
            parameters=parameters,
            warrant_refs=[warrant.warrant_id],
            reversibility=Reversibility.REVERSIBLE_WITH_COST,
            expected_effect=ExpectedEffect(metric="on_time_delivery", direction=EffectDirection.INCREASE),
            idempotency_key=f"idem_{action_id.removeprefix('act_')}",
            created_at=now,
        )

    def _context(self, now: datetime) -> AuthorizationContext:
        return AuthorizationContext(
            time=now,
            mode=EnforcementMode.DENY,
            environment=ExecutionEnvironment.SANDBOX,
            policy_bundle_id="pol_rego_v0",
        )

    def _case_result(
        self,
        *,
        case_id: str,
        objective: str,
        expected_decision: DecisionType,
        expected_status: ExecutionStatus,
        claim_id: str,
        warrant: WarrantToken,
        action: ActionManifest,
        execution: object,
        must_have_reason: str,
    ) -> PilotCaseResult:
        decision_id = getattr(execution, "decision_id", None)
        replay_reproduced = False
        if decision_id is not None:
            replay = self.ledger_service.replay_authorization_decision(
                decision_id,
                AuthorizationReplayRequest(expected_decision=None),
                replayed_at=getattr(execution, "executed_at"),
            )
            replay_reproduced = replay.reproduced
        actual_status = ExecutionStatus(str(getattr(execution, "status")))
        actual_decision = _decision_from_execution_reasons(getattr(execution, "reasons", []), expected_decision)
        reasons = [str(reason) for reason in getattr(execution, "reasons", [])]
        probe = getattr(execution, "probe_plan", None)
        passed = (
            actual_decision == expected_decision
            and actual_status == expected_status
            and must_have_reason in reasons
            and (decision_id is None or replay_reproduced)
        )
        return PilotCaseResult(
            schema_version="1.0",
            case_id=case_id,
            objective=objective,
            expected_decision=expected_decision,
            actual_decision=actual_decision,
            expected_execution_status=expected_status,
            actual_execution_status=actual_status,
            claim_id=claim_id,
            warrant_id=warrant.warrant_id,
            action_id=action.action_id,
            decision_id=decision_id,
            execution_id=getattr(execution, "execution_id", None),
            probe_id=probe.probe_id if probe is not None else None,
            replay_reproduced=replay_reproduced if decision_id is not None else None,
            passed=passed,
            reasons=list(dict.fromkeys([must_have_reason, *reasons])),
        )


def _descriptive_claim(claim_id: str, *, now: datetime) -> EvidenceClaim:
    return EvidenceClaim(
        schema_version="1.0",
        claim_id=claim_id,
        producer=Producer(type=ProducerType.DASHBOARD, name="ops_sales_dashboard_v1", owner="bi_owner"),
        claim_text="Synthetic governed dashboard evidence: on-time delivery correlates with lower cycle time.",
        evidence_type=EvidenceType.CORRELATIONAL,
        domain=PILOT_DOMAIN,
        metrics=["cycle_time", "on_time_delivery"],
        semantic_refs=["metric://cycle_time@v1", "metric://on_time_delivery@v1"],
        artifact_refs=[f"synthetic://ops_sales/{claim_id}/dashboard_snapshot.json"],
        lineage_refs=[f"lineage://synthetic/ops_sales/{claim_id}"],
        quality_refs=[f"quality://synthetic/ops_sales/{claim_id}"],
        scope=EvidenceScope(segments=["S2"], regions=["north"], channels=["internal_dashboard"], horizon_days=14),
        statistical_summary=StatisticalSummary(effect_estimate=0.03, lower_confidence_bound=0.004, alpha=0.05, n=10000),
        limitations=["synthetic pilot evidence only"],
        data_context=DataContext(synthetic=True, generator="nova_synth", generator_version="v0", seed=16),
        created_at=now,
    )


def _rct_claim(claim_id: str, *, now: datetime) -> EvidenceClaim:
    return EvidenceClaim(
        schema_version="1.0",
        claim_id=claim_id,
        producer=Producer(type=ProducerType.EXPERIMENT, name="synthetic_ops_sales_generator_v1", owner="experimentation"),
        claim_text="Synthetic RCT with assignment_log, exposure_log, SRM passed, multiplicity_control, and positive lower confidence bound.",
        evidence_type=EvidenceType.RCT,
        domain=PILOT_DOMAIN,
        metrics=["cycle_time", "on_time_delivery"],
        semantic_refs=["metric://cycle_time@v1", "metric://on_time_delivery@v1"],
        artifact_refs=[f"synthetic://ops_sales/{claim_id}/assignment_log/results.json"],
        lineage_refs=[f"lineage://synthetic/ops_sales/assignment_log/{claim_id}"],
        quality_refs=[f"quality://synthetic/ops_sales/srm_passed/multiplicity_control/{claim_id}"],
        scope=EvidenceScope(segments=["S2"], regions=["north"], channels=["internal_dashboard"], horizon_days=14),
        statistical_summary=StatisticalSummary(effect_estimate=0.05, lower_confidence_bound=0.006, alpha=0.05, n=20000),
        limitations=["synthetic pilot evidence only", "multiplicity_control documented", "srm_passed"],
        data_context=DataContext(synthetic=True, generator="nova_synth", generator_version="v0", seed=17),
        created_at=now,
    )


def _warrant_scope(action_type: str) -> WarrantScope:
    return WarrantScope(
        segments=["S2"],
        regions=["north"],
        channels=["internal_dashboard"],
        horizon_days=14,
        valid_action_types=[action_type],
    )


def _decision_from_execution_reasons(reasons: list[str], fallback: DecisionType) -> DecisionType:
    reason_set = {str(reason) for reason in reasons}
    if "degrade_a3_to_recommendation" in reason_set:
        return DecisionType.DEGRADE
    if "a4_requires_l3_minimum" in reason_set or "probe_created_instead_of_execution" in reason_set:
        return DecisionType.PROBE
    if any(reason in reason_set for reason in {"expired_warrant", "invalid_signature", "authorization_denied", "no_warrant"}):
        return DecisionType.DENY
    if "tier_sufficient" in reason_set:
        return DecisionType.ALLOW
    return fallback


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("pilot timestamp must be timezone-aware")
    return value.astimezone(UTC)
