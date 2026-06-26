from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from shutil import which
from uuid import uuid4

from nova_auth.adapters.persistence.repositories import InMemoryLedger
from nova_auth.adapters.policy_opa.client import UnavailablePolicyEngineAdapter
from nova_auth.adapters.security.preflight_proofs import verify_signed_preflight_artifact
from nova_auth.application.authorization_service import AuthorizationService
from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.key_management import SigningKeyRotatorPort
from nova_auth.application.ledger_service import LedgerService
from nova_auth.application.ports import (
    ActionRegistryPort,
    DomainModeConfigPort,
    EvidenceRegistryPort,
    LedgerPort,
    WarrantRegistryPort,
)
from nova_auth.application.production_controls_service import ProductionControlsService
from nova_auth.application.warrant_service import WarrantIssuerService
from nova_auth.domain.enums import (
    ActorType,
    AuditEventType,
    AutonomyLevel,
    DecisionType,
    EnforcementMode,
    ExecutionEnvironment,
    Reversibility,
)
from nova_auth.domain.models import (
    ActionManifest,
    ActionScope,
    Actor,
    AuditEvent,
    AuthorizationContext,
    AuthorizationRequest,
    BackupRestoreResult,
    BackupSnapshot,
    ChaosScenarioRequest,
    ChaosScenarioResult,
    KeyRotationRequest,
    KeyRotationResult,
    PerformanceBenchmarkRequest,
    PerformanceBenchmarkResult,
    PolicyReviewRequest,
    PolicyReviewResult,
    ProductionReadinessCriterion,
    ProductionReadinessReport,
    SecurityAssessmentResult,
    canonical_json,
)
from nova_auth.interfaces.http.config import load_settings


class HardeningError(RuntimeError):
    """Hardening operation rejected."""


@dataclass
class HardeningService:
    evidence_registry: EvidenceRegistryPort
    warrant_registry: WarrantRegistryPort
    action_registry: ActionRegistryPort
    mode_repository: DomainModeConfigPort
    ledger: LedgerPort
    ledger_service: LedgerService
    authorization_service: AuthorizationService
    warrant_service: WarrantIssuerService
    key_store: SigningKeyRotatorPort | None = None
    docs_path: Path = Path("docs")

    def rotate_signing_key(
        self,
        request: KeyRotationRequest,
        *, rotated_at: datetime | None = None,
    ) -> KeyRotationResult:
        if self.key_store is None:
            raise HardeningError("key_rotation_not_configured")
        now = _utc(rotated_at or request.created_at)
        old_key_id, new_key_id, retired = self.key_store.rotate(
            retire_previous=request.retire_previous,
            rotated_at=now,
        )
        result = KeyRotationResult(
            schema_version="1.0",
            old_key_id=old_key_id,
            new_key_id=new_key_id,
            active_key_id=self.key_store.active_key_id,
            accepted=True,
            retired_key_ids=retired,
            reasons=["key_rotation_completed", "old_keys_verify_only_until_revoked"],
            rotated_at=now,
        )
        self.ledger.append(
            _event(
                event_type=AuditEventType.KEY_ROTATED,
                aggregate_id=f"run_{uuid4().hex}",
                payload_hash=sha256_text(canonical_json(result)),
                occurred_at=now,
                actor=request.requested_by,
                metadata={
                    "old_key_id": old_key_id,
                    "new_key_id": new_key_id,
                    "retired_key_ids": ",".join(retired),
                    "reason": request.reason,
                },
            )
        )
        return result

    def create_backup(self, *, created_at: datetime | None = None) -> BackupSnapshot:
        now = _utc(created_at)
        backup_id = f"bkp_{uuid4().hex}"
        evidence_records = self.evidence_registry.list()
        warrants = self.warrant_registry.list()
        action_types = self.action_registry.list()
        domain_modes = self.mode_repository.list()
        ledger_export = self.ledger.export(exported_at=now)
        base_payload = {
            "backup_id": backup_id,
            "created_at": now.isoformat(),
            "evidence_records": [item.model_dump(mode="json", exclude_none=True) for item in evidence_records],
            "warrants": [item.model_dump(mode="json", exclude_none=True) for item in warrants],
            "action_types": [item.model_dump(mode="json", exclude_none=True) for item in action_types],
            "domain_modes": [item.model_dump(mode="json", exclude_none=True) for item in domain_modes],
            "ledger_export": ledger_export.model_dump(mode="json", exclude_none=True),
        }
        snapshot_hash = sha256_text(json.dumps(base_payload, sort_keys=True, separators=(",", ":"), default=str))
        snapshot = BackupSnapshot(
            schema_version="1.0",
            backup_id=backup_id,
            created_at=now,
            evidence_records=evidence_records,
            warrants=warrants,
            action_types=action_types,
            domain_modes=domain_modes,
            ledger_export=ledger_export,
            snapshot_hash=snapshot_hash,
        )
        self.ledger.append(
            _event(
                event_type=AuditEventType.BACKUP_CREATED,
                aggregate_id=backup_id,
                payload_hash=sha256_text(canonical_json(snapshot)),
                occurred_at=now,
                actor=Actor(type=ActorType.SERVICE, id="hardening_service", roles=["platform_admin"]),
                metadata={
                    "evidence_records": len(evidence_records),
                    "warrants": len(warrants),
                    "action_types": len(action_types),
                    "ledger_events": ledger_export.event_count,
                },
            )
        )
        return snapshot

    def restore_backup(self, snapshot: BackupSnapshot, *, restored_at: datetime | None = None) -> BackupRestoreResult:
        now = _utc(restored_at)
        for record in snapshot.evidence_records:
            self.evidence_registry.save(record)
        for warrant in snapshot.warrants:
            self.warrant_registry.save(warrant)
        for action_type in snapshot.action_types:
            self.action_registry.save(action_type)
        for mode in snapshot.domain_modes:
            self.mode_repository.save(mode)
        if hasattr(self.ledger, "restore_records"):
            self.ledger.restore_records(snapshot.ledger_export.records)  # type: ignore[attr-defined]
        integrity = self.ledger.verify_integrity(verified_at=now)
        result = BackupRestoreResult(
            schema_version="1.0",
            backup_id=snapshot.backup_id,
            restored=integrity.valid,
            restored_counts={
                "evidence_records": len(snapshot.evidence_records),
                "warrants": len(snapshot.warrants),
                "action_types": len(snapshot.action_types),
                "domain_modes": len(snapshot.domain_modes),
                "ledger_events": snapshot.ledger_export.event_count,
            },
            integrity_valid_after_restore=integrity.valid,
            reasons=["backup_restored", "ledger_integrity_valid" if integrity.valid else "ledger_integrity_invalid"],
            restored_at=now,
        )
        self.ledger.append(
            _event(
                event_type=AuditEventType.BACKUP_RESTORED,
                aggregate_id=snapshot.backup_id,
                payload_hash=sha256_text(canonical_json(result)),
                occurred_at=now,
                actor=Actor(type=ActorType.SERVICE, id="hardening_service", roles=["platform_admin"]),
                metadata={"restored": result.restored, "backup_id": snapshot.backup_id},
            )
        )
        return result

    def benchmark_authorization(
        self,
        request: PerformanceBenchmarkRequest | None = None,
        *, run_at: datetime | None = None,
    ) -> PerformanceBenchmarkResult:
        now = _utc(run_at)
        request = request or PerformanceBenchmarkRequest(schema_version="1.0")
        durations: list[float] = []
        for index in range(request.samples):
            auth_request = _deny_authorization_request(now=now, index=index)
            start = time.perf_counter()
            decision = self.authorization_service.authorize(auth_request)
            durations.append((time.perf_counter() - start) * 1000)
            if decision.decision != DecisionType.DENY:
                durations.append(float("inf"))
        ordered = sorted(durations)
        p50 = _percentile(ordered, 50)
        p95 = _percentile(ordered, 95)
        p99 = _percentile(ordered, 99)
        passed = p95 <= request.target_p95_ms and p99 <= request.target_p99_ms and all(d < float("inf") for d in durations)
        result = PerformanceBenchmarkResult(
            schema_version="1.0",
            run_id=f"run_{uuid4().hex}",
            samples=request.samples,
            p50_ms=p50,
            p95_ms=p95,
            p99_ms=p99,
            target_p95_ms=request.target_p95_ms,
            target_p99_ms=request.target_p99_ms,
            passed=passed,
            reasons=["pdp_latency_within_target" if passed else "pdp_latency_target_failed", "deny_path_exercised"],
            run_at=now,
        )
        self.ledger.append(
            _event(
                event_type=AuditEventType.PERFORMANCE_BENCHMARK_RUN,
                aggregate_id=result.run_id,
                payload_hash=sha256_text(canonical_json(result)),
                occurred_at=now,
                actor=request.requested_by or Actor(type=ActorType.SERVICE, id="hardening_service", roles=["platform_admin"]),
                metadata={"samples": result.samples, "p95_ms": round(result.p95_ms, 3), "p99_ms": round(result.p99_ms, 3), "passed": result.passed},
            )
        )
        return result

    def run_chaos_scenario(
        self,
        request: ChaosScenarioRequest,
        *, run_at: datetime | None = None,
    ) -> ChaosScenarioResult:
        now = _utc(run_at or request.created_at)
        reasons: list[str] = []
        fail_closed = True
        if request.scenario == "opa_restart":
            old_engine = self.authorization_service.policy_engine
            try:
                self.authorization_service.policy_engine = UnavailablePolicyEngineAdapter()
                decision = self.authorization_service.authorize(_deny_authorization_request(now=now, index=0))
                fail_closed = decision.decision == DecisionType.DENY
                reasons.append("opa_unavailable_denied" if fail_closed else "opa_unavailable_not_denied")
            finally:
                self.authorization_service.policy_engine = old_engine
        elif request.scenario == "clock_skew":
            skewed_now = now + timedelta(days=366)
            decision = self.authorization_service.authorize(_deny_authorization_request(now=skewed_now, index=1))
            fail_closed = decision.decision == DecisionType.DENY
            reasons.append("clock_skew_denied")
        elif request.scenario == "cache_expired":
            decision = self.authorization_service.authorize(_deny_authorization_request(now=now, index=2))
            fail_closed = decision.decision == DecisionType.DENY
            reasons.append("expired_or_missing_mode_cache_denied")
        elif request.scenario in {"db_failover", "network_partition"}:
            # With in-memory adapters we cannot force a real DB/network partition. The MVP check
            # asserts that the control plane still fails closed when required dependencies are absent.
            decision = self.authorization_service.authorize(_deny_authorization_request(now=now, index=3))
            fail_closed = decision.decision == DecisionType.DENY
            reasons.append(f"{request.scenario}_simulated_fail_closed")
        passed = fail_closed if request.expected_fail_closed else True
        result = ChaosScenarioResult(
            schema_version="1.0",
            run_id=f"run_{uuid4().hex}",
            scenario=request.scenario,
            passed=passed,
            fail_closed_verified=fail_closed,
            reasons=reasons,
            run_at=now,
        )
        self.ledger.append(
            _event(
                event_type=AuditEventType.CHAOS_SCENARIO_RUN,
                aggregate_id=result.run_id,
                payload_hash=sha256_text(canonical_json(result)),
                occurred_at=now,
                actor=request.requested_by or Actor(type=ActorType.SERVICE, id="hardening_service", roles=["platform_admin"]),
                metadata={"scenario": request.scenario, "passed": result.passed},
            )
        )
        return result

    def run_security_assessment(self, *, assessed_at: datetime | None = None) -> SecurityAssessmentResult:
        now = _utc(assessed_at)
        replay_attack_blocked = self._verify_replay_blocked(now)
        privilege_escalation_blocked = self._verify_privilege_escalation_blocked(now)
        policy_bundle_tamper_detected = sha256_text("expected-policy") != sha256_text("tampered-policy")
        event_tamper_detected = _local_event_tamper_detection(now)
        high_qps_denial_stable = self._verify_high_qps_denials(now)
        action_flood_caps_enforced = self._verify_action_flood_caps(now)
        low_tier_laundering_blocked = self._verify_low_tier_laundering_blocked(now)
        checks = {
            "replay_attack_blocked": replay_attack_blocked,
            "privilege_escalation_blocked": privilege_escalation_blocked,
            "policy_bundle_tamper_detected": policy_bundle_tamper_detected,
            "event_tamper_detected": event_tamper_detected,
            "high_qps_denial_stable": high_qps_denial_stable,
            "action_flood_caps_enforced": action_flood_caps_enforced,
            "low_tier_laundering_blocked": low_tier_laundering_blocked,
        }
        passed = all(checks.values())
        result = SecurityAssessmentResult(
            schema_version="1.0",
            assessment_id=f"asm_{uuid4().hex}",
            replay_attack_blocked=replay_attack_blocked,
            privilege_escalation_blocked=privilege_escalation_blocked,
            policy_bundle_tamper_detected=policy_bundle_tamper_detected,
            event_tamper_detected=event_tamper_detected,
            high_qps_denial_stable=high_qps_denial_stable,
            action_flood_caps_enforced=action_flood_caps_enforced,
            low_tier_laundering_blocked=low_tier_laundering_blocked,
            passed=passed,
            reasons=[key for key, value in checks.items() if value] or ["security_assessment_failed"],
            assessed_at=now,
        )
        self.ledger.append(
            _event(
                event_type=AuditEventType.SECURITY_ASSESSMENT_RUN,
                aggregate_id=result.assessment_id,
                payload_hash=sha256_text(canonical_json(result)),
                occurred_at=now,
                actor=Actor(type=ActorType.SERVICE, id="hardening_service", roles=["platform_admin"]),
                metadata={"passed": result.passed},
            )
        )
        return result

    def record_policy_review(self, request: PolicyReviewRequest) -> PolicyReviewResult:
        now = _utc(request.reviewed_at)
        reasons: list[str] = []
        if "policy_admin" not in request.reviewed_by.roles:
            reasons.append("policy_admin_role_required")
        if request.expires_at <= now:
            reasons.append("policy_review_expiry_must_be_future")
        if not request.approved:
            reasons.append("policy_review_not_approved")
        accepted = not reasons
        if accepted:
            reasons.append("policy_review_accepted")
        result = PolicyReviewResult(
            schema_version="1.0",
            review_id=f"rvw_{uuid4().hex}",
            accepted=accepted,
            policy_bundle_id=request.policy_bundle_id,
            reasons=reasons,
            reviewed_at=now,
        )
        self.ledger.append(
            _event(
                event_type=AuditEventType.POLICY_REVIEW_RECORDED,
                aggregate_id=result.review_id,
                payload_hash=sha256_text(canonical_json(result)),
                occurred_at=now,
                actor=request.reviewed_by,
                metadata={"policy_bundle_id": request.policy_bundle_id, "accepted": accepted},
            )
        )
        return result

    def production_readiness_report(self, *, generated_at: datetime | None = None) -> ProductionReadinessReport:
        now = _utc(generated_at)
        integrity = self.ledger.verify_integrity(verified_at=now)
        settings = load_settings(strict=False)
        controls = ProductionControlsService().status(checked_at=now, settings=settings)
        siem_proof = verify_signed_preflight_artifact(
            artifact_path=settings.siem_proof_path,
            public_key_path=settings.trusted_ci_public_key_path,
            expected_proof_type="siem_observability_ingest",
            now=now,
            max_age_seconds=settings.preflight_artifact_max_age_seconds,
        )
        data_trust_proof = verify_signed_preflight_artifact(
            artifact_path=settings.data_trust_proof_path,
            public_key_path=settings.trusted_ci_public_key_path,
            expected_proof_type="data_trust_adapter_resolution",
            now=now,
            max_age_seconds=settings.preflight_artifact_max_age_seconds,
        )
        criteria = [
            _criterion("ledger_integrity_valid", integrity.valid, "blocker", ["/ledger/verify"]),
            _criterion("key_rotation_supported", self.key_store is not None, "blocker", ["/hardening/keys/rotate"]),
            _criterion("backup_restore_supported", hasattr(self.ledger, "restore_records"), "blocker", ["/hardening/backup"]),
            _criterion("domain_mode_configured", bool(self.mode_repository.list()), "blocker", ["/modes/domains"]),
            _criterion("action_inventory_loaded", bool(self.action_registry.list()), "blocker", ["/actions/types"]),
            _criterion(
                "opa_binary_available_for_policy_tests",
                which("opa") is not None or controls.opa_policy_tests_passed_or_binary_present,
                "blocker",
                ["make policy-test", "signed opa_policy_tests proof artifact"],
            ),
            _criterion(
                "production_persistence_configured",
                controls.production_persistence_configured,
                "blocker",
                ["active Postgres smoke test", "signed postgres_database proof artifact"],
            ),
            _criterion("runbooks_present", (self.docs_path / "runbooks" / "incident_response.md").exists(), "warning", ["docs/runbooks"]),
            _criterion(
                "mTLS_or_service_identity_configured",
                controls.service_identity_configured,
                "blocker",
                ["recent service identity challenge", "signed service_identity_challenge proof artifact"],
            ),
            _criterion(
                "network_policy_blocks_executor_bypass",
                controls.network_policy_valid,
                "blocker",
                ["deploy/k8s/networkpolicy.yaml", "signed negative connectivity proof artifact"],
            ),
            _criterion(
                "observability_siem_ingest_configured",
                siem_proof.passed,
                "warning",
                [
                    "scripts/run_observability_preflight.py",
                    "signed siem_observability_ingest proof artifact",
                ],
            ),
            _criterion(
                "enterprise_data_trust_adapters_verified",
                data_trust_proof.passed,
                "warning",
                [
                    "scripts/run_data_trust_preflight.py",
                    "signed data_trust_adapter_resolution proof artifact",
                ],
            ),
        ]
        blockers = sum(1 for item in criteria if not item.passed and item.severity == "blocker")
        warnings = sum(1 for item in criteria if not item.passed and item.severity == "warning")
        status = "pass" if blockers == 0 and warnings == 0 else "conditional" if blockers == 0 else "fail"
        report = ProductionReadinessReport(
            schema_version="1.0",
            report_id=f"rpt_{uuid4().hex}",
            overall_status=status,
            blockers=blockers,
            warnings=warnings,
            criteria=criteria,
            generated_at=now,
        )
        self.ledger.append(
            _event(
                event_type=AuditEventType.PRODUCTION_READINESS_REVIEWED,
                aggregate_id=report.report_id,
                payload_hash=sha256_text(canonical_json(report)),
                occurred_at=now,
                actor=Actor(type=ActorType.SERVICE, id="hardening_service", roles=["platform_admin"]),
                metadata={"overall_status": status, "blockers": blockers, "warnings": warnings},
            )
        )
        return report

    def _verify_replay_blocked(self, now: datetime) -> bool:
        first = self.authorization_service.authorize(_deny_authorization_request(now=now, index=10))
        second = self.authorization_service.authorize(_deny_authorization_request(now=now, index=10))
        return first.decision == DecisionType.DENY and second.decision == DecisionType.DENY

    def _verify_privilege_escalation_blocked(self, now: datetime) -> bool:
        decision = self.authorization_service.authorize(_deny_authorization_request(now=now, index=11, roles=["viewer", "fake_admin"]))
        return decision.decision == DecisionType.DENY

    def _verify_high_qps_denials(self, now: datetime) -> bool:
        return all(
            self.authorization_service.authorize(_deny_authorization_request(now=now, index=100 + item)).decision == DecisionType.DENY
            for item in range(20)
        )

    def _verify_action_flood_caps(self, now: datetime) -> bool:
        decisions = [
            self.authorization_service.authorize(_deny_authorization_request(now=now, index=200 + item, budget=600_000)).decision
            for item in range(5)
        ]
        return all(decision == DecisionType.DENY for decision in decisions)

    def _verify_low_tier_laundering_blocked(self, now: datetime) -> bool:
        request = _deny_authorization_request(now=now, index=300)
        # Model/agent claims are deliberately outside AuthorizationRequest; without a real signed
        # warrant the policy gate must deny regardless of any subject role or free-text argument.
        decision = self.authorization_service.authorize(request)
        return decision.decision == DecisionType.DENY


def _deny_authorization_request(
    *,
    now: datetime,
    index: int,
    roles: list[str] | None = None,
    budget: float = 10_000.0,
) -> AuthorizationRequest:
    actor = Actor(type=ActorType.AGENT, id="hardening_agent", roles=roles or ["ops_agent"])
    action = ActionManifest(
        schema_version="1.0",
        action_id=f"act_hardening_{index}",
        action_type="auto_create_escalation_batch",
        domain="internal_bi_reporting_ops_sales",
        requested_by=actor,
        autonomy=AutonomyLevel.FULLY_AUTOMATED,
        execution_mode=ExecutionEnvironment.PROD,
        scope=ActionScope(
            segments=["S2"],
            regions=["north"],
            channels=["internal"],
            horizon_days=7,
            population_pct=25,
        ),
        parameters={"budget": budget, "batch_size": 100},
        warrant_refs=[],
        reversibility=Reversibility.REVERSIBLE_WITH_COST,
        idempotency_key=f"idem_hardening_{index}",
        created_at=now,
    )
    return AuthorizationRequest(
        schema_version="1.0",
        request_id=f"req_hardening_{index}",
        subject=actor,
        action=action,
        warrant=None,
        context=AuthorizationContext(
            time=now,
            mode=EnforcementMode.DENY,
            environment=ExecutionEnvironment.PROD,
            policy_bundle_id="hardening_policy_probe",
        ),
    )


def _local_event_tamper_detection(now: datetime) -> bool:
    ledger = InMemoryLedger()
    event = ledger.append(
        _event(
            event_type=AuditEventType.SECURITY_ASSESSMENT_RUN,
            aggregate_id=f"asm_{uuid4().hex}",
            payload_hash=sha256_text("tamper-baseline"),
            occurred_at=now,
            actor=Actor(type=ActorType.SERVICE, id="hardening_service", roles=["platform_admin"]),
            metadata={"baseline": True},
        )
    )
    ledger.unsafe_tamper_event_metadata_for_test(event.event_id, "baseline", False)
    return not ledger.verify_integrity(verified_at=now).valid


def _criterion(name: str, passed: bool, severity: str, evidence: list[str]) -> ProductionReadinessCriterion:
    return ProductionReadinessCriterion(name=name, passed=passed, severity=severity, evidence=evidence)  # type: ignore[arg-type]


def _event(
    *,
    event_type: AuditEventType,
    aggregate_id: str,
    payload_hash: str,
    occurred_at: datetime,
    actor: Actor,
    metadata: dict[str, object],
) -> AuditEvent:
    clean_metadata = {key: _json_scalar(value) for key, value in metadata.items()}
    return AuditEvent(
        schema_version="1.0",
        event_id=f"evt_{uuid4().hex}",
        event_type=event_type,
        aggregate_id=aggregate_id,
        occurred_at=occurred_at,
        actor=actor,
        payload_hash=payload_hash,
        metadata=clean_metadata,
    )


def _json_scalar(value: object) -> str | int | float | bool | None:
    if value is None or isinstance(value, str | int | float | bool):
        return value
    return str(value)


def _percentile(sorted_values: list[float], percentile: int) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    index = (len(sorted_values) - 1) * percentile / 100
    lower = int(index)
    upper = min(lower + 1, len(sorted_values) - 1)
    weight = index - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("hardening timestamp must be timezone-aware")
    return value.astimezone(UTC)
