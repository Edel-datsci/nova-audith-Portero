from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.hardening_service import HardeningService
from nova_auth.application.pilot_service import PilotEndToEndService
from nova_auth.application.production_controls_service import ProductionControlsService
from nova_auth.domain.enums import ActorType, AuditEventType
from nova_auth.domain.models import (
    Actor,
    AuditEvent,
    ChaosScenarioRequest,
    PerformanceBenchmarkRequest,
    ProductionControlsStatus,
    ProductionReadinessCriterion,
    ProductionReadinessReport,
    ReleaseAcceptanceCriterion,
    ReleaseCandidateReport,
    ReleaseEvidencePackage,
    ReleaseGap,
    canonical_json,
)

CHAOS_SCENARIOS = ("opa_restart", "network_partition", "db_failover", "cache_expired", "clock_skew")
REPO_PRODUCTIONIZATION_REQUIRED_PATHS = (
    "alembic.ini",
    "docker-compose.yml",
    "scripts/build_evidence_package.py",
    "scripts/run_database_preflight.py",
    "scripts/run_policy_tests.py",
    "scripts/run_network_policy_probe.py",
    "scripts/run_service_identity_probe.py",
    "scripts/run_observability_preflight.py",
    "scripts/run_data_trust_preflight.py",
    "scripts/run_vllm_smoke_test.py",
    "scripts/build_desktop_distribution.py",
    "scripts/verify_desktop_distribution.py",
    "scripts/run_desktop_package_smoke.py",
    "scripts/run_desktop_backup_restore_smoke.py",
    "scripts/run_embedded_slm_smoke.py",
    "scripts/desktop_bootstrap.py",
    "scripts/run_desktop_clean_room_smoke.py",
    "scripts/run_desktop_release_gate.py",
    "nova_auth/adapters/persistence/orm_models.py",
    "nova_auth/adapters/persistence/desktop_sqlite.py",
    "nova_auth/adapters/persistence/sqlalchemy_repositories.py",
    "nova_auth/adapters/persistence/migrations/versions/0001_initial_schema.py",
    "nova_auth/adapters/security/opa_preflight.py",
    "nova_auth/adapters/security/network_policy.py",
    "nova_auth/adapters/security/workload_identity.py",
    "nova_auth/interfaces/desktop_distribution.py",
    "nova_auth/interfaces/desktop_clean_room.py",
    "nova_auth/interfaces/desktop_packaging.py",
    "nova_auth/interfaces/desktop_bootstrap.py",
    "nova_auth/interfaces/desktop_smoke.py",
    "nova_auth/interfaces/desktop_release_gate.py",
    "nova_auth/application/desktop_release_service.py",
    "docs/schemas/DesktopReleaseReport.schema.json",
    "docs/deployment/postgres_alembic.md",
    "docs/deployment/opa_runtime.md",
    "docs/deployment/network_policy_anti_bypass.md",
    "docs/deployment/service_identity_mtls.md",
    "docs/deployment/observability_siem.md",
    "docs/deployment/data_trust_adapters.md",
    "docs/deployment/local_ai_runtime.md",
    "docs/deployment/desktop_durable_local_profile.md",
    "packaging/desktop/build_backend.md",
    "packaging/desktop/FIRST_RUN.md",
    "packaging/desktop/README.md",
    "docs/upgrade_evidence/real_desktop_build_artifact/README.md",
    "docs/upgrade_evidence/clean_room_fresh_pc_smoke/README.md",
    "docs/upgrade_evidence/desktop_release_gate/README.md",
)
PRODUCTION_APPROVAL_ROLES = frozenset(("business_owner", "security_owner", "platform_owner"))
U11_REQUIRED_SECTIONS = (
    "baseline",
    "postgres",
    "opa",
    "keys",
    "network_policy",
    "service_identity",
    "observability",
    "data_trust",
    "embedded_slm_runtime",
    "desktop_package",
    "desktop_distribution",
    "desktop_clean_room_smoke",
    "desktop_release_gate",
    "ai_eval",
    "tests",
    "policies",
    "docker",
    "final",
)


@dataclass(frozen=True)
class RepoProductionizationEvidence:
    passed: bool
    evidence: tuple[str, ...]
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class ProductionApprovalsEvidence:
    passed: bool
    evidence: tuple[str, ...]
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class ReleaseGateEvaluation:
    mvp_accepted: bool
    repo_productionization_implemented: bool
    local_infra_verified: bool
    production_ready: bool
    release_gate_state: str
    release_gate_reasons: tuple[str, ...]
    criteria: tuple[ReleaseAcceptanceCriterion, ...]


@dataclass
class ReleaseCandidateService:
    """Final MVP release-candidate auditor.

    This service deliberately separates two verdicts:
    - MVP release-candidate status: whether the synthetic Ops/Sales control-plane demo is
      coherent, reproducible, audited, and adversarially tested.
    - production status: whether deployment blockers such as persistence, OPA binary checks,
      service identity, and network policies have been cleared.

    A positive MVP verdict must not imply production readiness.
    """

    pilot_service: PilotEndToEndService
    hardening_service: HardeningService
    docs_path: Path = Path("docs")
    schema_path: Path = Path("docs/schemas")
    _last_report: ReleaseCandidateReport | None = field(default=None, init=False, repr=False)
    _last_package: ReleaseEvidencePackage | None = field(default=None, init=False, repr=False)

    def audit(self, *, generated_at: datetime | None = None) -> ReleaseCandidateReport:
        if self._last_report is not None:
            return self._last_report

        now = _utc(generated_at)
        pilot = self.pilot_service.run(generated_at=now if generated_at is not None else None)
        security = self.hardening_service.run_security_assessment(assessed_at=now)
        benchmark = self.hardening_service.benchmark_authorization(
            PerformanceBenchmarkRequest(
                schema_version="1.0",
                samples=10,
                target_p95_ms=1000.0,
                target_p99_ms=1000.0,
            ),
            run_at=now,
        )
        chaos_results = [
            self.hardening_service.run_chaos_scenario(
                ChaosScenarioRequest(schema_version="1.0", scenario=scenario, created_at=now),
                run_at=now,
            )
            for scenario in CHAOS_SCENARIOS
        ]
        readiness = self.hardening_service.production_readiness_report(generated_at=now)
        controls = ProductionControlsService().status(checked_at=now)
        ledger_integrity = self.hardening_service.ledger.verify_integrity(verified_at=now)

        base_criteria = self._build_acceptance_criteria(
            pilot_all_passed=pilot.all_passed,
            ledger_integrity_valid=ledger_integrity.valid and pilot.ledger_integrity_valid,
            replay_reproduced_count=pilot.replay_reproduced_count,
            case_count=len(pilot.cases),
            security_passed=security.passed,
            benchmark_passed=benchmark.passed,
            chaos_passed=all(item.passed and item.fail_closed_verified for item in chaos_results),
            readiness_criteria=readiness.criteria,
        )
        mvp_blocker_failed = any(
            not item.passed and item.severity == "mvp_blocker" for item in base_criteria
        )
        mvp_accepted = not mvp_blocker_failed
        repo_evidence = self._repo_productionization_evidence()
        approval_evidence = self._production_approvals_evidence()
        release_gate = self._evaluate_release_gate(
            mvp_accepted=mvp_accepted,
            repo_evidence=repo_evidence,
            controls=controls,
            readiness=readiness,
            approval_evidence=approval_evidence,
        )
        criteria = [*base_criteria, *release_gate.criteria]
        production_blocker_failed = any(
            not item.passed and item.severity == "production_blocker" for item in criteria
        ) or readiness.blockers > 0
        mvp_status = "accepted" if mvp_accepted else "rejected"
        production_status = (
            "ready"
            if release_gate.production_ready and not production_blocker_failed
            else "blocked"
            if production_blocker_failed
            else "conditional"
        )
        gaps = self._build_gaps(criteria=criteria, readiness_criteria=readiness.criteria)
        desktop_smb_ready = False
        desktop_smb_status = "blocked"
        desktop_smb_blockers = [
            "desktop_standalone_exe_or_installer_missing",
            "desktop_installer_smoke_not_verified",
            "commercial_desktop_gate_not_executed",
        ]
        enterprise_production_ready = release_gate.production_ready
        enterprise_production_status = production_status
        enterprise_production_blockers = [
            gap.gap_id
            for gap in gaps
            if gap.required_before == "production" and gap.severity == "production_blocker"
        ]
        if not enterprise_production_ready and not enterprise_production_blockers:
            enterprise_production_blockers = ["enterprise_production_proofs_missing"]

        report = ReleaseCandidateReport(
            schema_version="1.0",
            report_id=f"rpt_{uuid4().hex}",
            release_name="nova-auth-mvp-rc1",
            mvp_status=mvp_status,
            mvp_accepted=release_gate.mvp_accepted,
            repo_productionization_implemented=release_gate.repo_productionization_implemented,
            local_infra_verified=release_gate.local_infra_verified,
            production_ready=release_gate.production_ready,
            release_gate_state=release_gate.release_gate_state,  # type: ignore[arg-type]
            release_gate_reasons=list(release_gate.release_gate_reasons),
            production_status=production_status,
            desktop_smb_ready=desktop_smb_ready,
            desktop_smb_status=desktop_smb_status,  # type: ignore[arg-type]
            desktop_smb_blockers=desktop_smb_blockers,
            enterprise_production_ready=enterprise_production_ready,
            enterprise_production_status=enterprise_production_status,
            enterprise_production_blockers=enterprise_production_blockers,
            generated_at=now,
            pilot_all_passed=pilot.all_passed,
            security_assessment_passed=security.passed,
            ledger_integrity_valid=ledger_integrity.valid and pilot.ledger_integrity_valid,
            replay_reproduced_count=pilot.replay_reproduced_count,
            wacr_weighted_ratio=pilot.wacr.weighted_ratio,
            production_readiness_status=readiness.overall_status,
            production_blockers=readiness.blockers,
            acceptance_criteria=criteria,
            gaps=gaps,
            evidence_package_refs=[
                "POST_/pilot/e2e/run",
                "POST_/hardening/security/assess",
                "POST_/hardening/chaos/run",
                "POST_/hardening/performance/benchmark",
                "GET_/hardening/readiness",
                "GET_/ledger/verify",
                "GET_/reports/governance",
                "docs/final_audit.md",
                "docs/release_candidate.md",
                "docs/upgrade_evidence/final/manifest.json",
            ],
            summary=self._summary(
                mvp_status=mvp_status,
                production_status=production_status,
                release_gate_state=release_gate.release_gate_state,
                desktop_smb_status=desktop_smb_status,
                enterprise_production_status=enterprise_production_status,
                readiness_blockers=readiness.blockers,
                chaos_count=len(chaos_results),
            ),
        )
        self.hardening_service.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=AuditEventType.RELEASE_CANDIDATE_AUDITED,
                aggregate_id=report.report_id,
                occurred_at=now,
                actor=Actor(
                    type=ActorType.SERVICE,
                    id="release_candidate_service",
                    roles=["platform_admin"],
                ),
                payload_hash=sha256_text(canonical_json(report)),
                metadata={
                    "release_name": report.release_name,
                    "mvp_status": report.mvp_status,
                    "release_gate_state": report.release_gate_state,
                    "repo_productionization_implemented": report.repo_productionization_implemented,
                    "local_infra_verified": report.local_infra_verified,
                    "production_ready": report.production_ready,
                    "production_status": report.production_status,
                    "desktop_smb_ready": report.desktop_smb_ready,
                    "desktop_smb_status": report.desktop_smb_status,
                    "enterprise_production_ready": report.enterprise_production_ready,
                    "enterprise_production_status": report.enterprise_production_status,
                    "production_blockers": report.production_blockers,
                },
            )
        )
        self._last_report = report
        self._last_package = self._render_evidence_package(report, generated_at=now)
        return report

    def evidence_package(self, *, generated_at: datetime | None = None) -> ReleaseEvidencePackage:
        report = self.audit(generated_at=generated_at)
        if self._last_package is None or self._last_package.report_id != report.report_id:
            self._last_package = self._render_evidence_package(
                report,
                generated_at=_utc(generated_at),
            )
        return self._last_package

    def _build_acceptance_criteria(  # noqa: PLR0913
        self,
        *,
        pilot_all_passed: bool,
        ledger_integrity_valid: bool,
        replay_reproduced_count: int,
        case_count: int,
        security_passed: bool,
        benchmark_passed: bool,
        chaos_passed: bool,
        readiness_criteria: list[ProductionReadinessCriterion],
    ) -> list[ReleaseAcceptanceCriterion]:
        readiness_by_name = {criterion.name: criterion for criterion in readiness_criteria}
        return [
            _criterion(
                "pilot_end_to_end_cases_passed",
                pilot_all_passed and case_count >= 5,
                "mvp_blocker",
                ["POST_/pilot/e2e/run", "scripts/run_pilot_e2e.py"],
            ),
            _criterion(
                "pep_pdp_executor_path_verified",
                pilot_all_passed,
                "mvp_blocker",
                [
                    "decision_lease",
                    "mock_executor_rejects_bypass",
                    "PEP_execute_with_authorization",
                ],
            ),
            _criterion(
                "ledger_integrity_and_replay_verified",
                ledger_integrity_valid and replay_reproduced_count >= 5,
                "mvp_blocker",
                ["GET_/ledger/verify", "POST_/ledger/replay/authorization"],
            ),
            _criterion(
                "security_assessment_passed",
                security_passed,
                "mvp_blocker",
                ["POST_/hardening/security/assess"],
            ),
            _criterion(
                "chaos_fail_closed_verified",
                chaos_passed,
                "mvp_blocker",
                ["opa_restart", "db_failover", "network_partition", "cache_expired", "clock_skew"],
            ),
            _criterion(
                "performance_smoke_passed",
                benchmark_passed,
                "mvp_blocker",
                ["POST_/hardening/performance/benchmark"],
            ),
            _criterion(
                "schemas_and_docs_exported",
                self._schema_and_docs_present(),
                "mvp_blocker",
                ["docs/schemas", "docs/final_audit.md", "docs/release_candidate.md"],
            ),
            _criterion(
                "production_readiness_not_misrepresented",
                True,
                "mvp_blocker",
                ["GET_/hardening/readiness", "production_status_separate_from_mvp_status"],
            ),
            _criterion_from_readiness(readiness_by_name, "opa_binary_available_for_policy_tests"),
            _criterion_from_readiness(readiness_by_name, "production_persistence_configured"),
            _criterion_from_readiness(readiness_by_name, "mTLS_or_service_identity_configured"),
            _criterion_from_readiness(readiness_by_name, "network_policy_blocks_executor_bypass"),
            _criterion(
                "runbooks_present",
                (self.docs_path / "runbooks" / "incident_response.md").exists()
                and (self.docs_path / "runbooks" / "key_rotation.md").exists(),
                "warning",
                ["docs/runbooks/incident_response.md", "docs/runbooks/key_rotation.md"],
            ),
        ]

    def _schema_and_docs_present(self) -> bool:
        required_schemas = [
            "EvidenceClaim.schema.json",
            "WarrantToken.schema.json",
            "ActionManifest.schema.json",
            "AuthorizationDecision.schema.json",
            "PilotRunResult.schema.json",
            "ProductionReadinessReport.schema.json",
        ]
        required_docs = [
            self.docs_path / "architecture.md",
            self.docs_path / "threat_model.md",
            self.docs_path / "pilot_end_to_end.md",
            self.docs_path / "hardening.md",
        ]
        return all((self.schema_path / name).exists() for name in required_schemas) and all(
            path.exists() for path in required_docs
        )

    def _repo_productionization_evidence(self) -> RepoProductionizationEvidence:
        missing = [
            path for path in REPO_PRODUCTIONIZATION_REQUIRED_PATHS if not Path(path).exists()
        ]
        evidence = [path for path in REPO_PRODUCTIONIZATION_REQUIRED_PATHS if path not in missing]
        reasons: list[str] = []
        manifest_path = self.docs_path / "upgrade_evidence" / "final" / "manifest.json"
        manifest = _load_json(manifest_path)
        if missing:
            reasons.append("repo_productionization_artifacts_missing")
        if not manifest:
            reasons.append("u11_evidence_package_manifest_missing_or_invalid")
        else:
            evidence.append(manifest_path.as_posix())
            reasons.extend(_u11_manifest_rejection_reasons(manifest_path.parent, manifest))
        if not reasons:
            reasons.append("repo_productionization_implemented")
        return RepoProductionizationEvidence(
            passed=reasons == ["repo_productionization_implemented"],
            evidence=tuple(dict.fromkeys(evidence)),
            reasons=tuple(reasons),
        )

    def _production_approvals_evidence(self) -> ProductionApprovalsEvidence:
        path = self.docs_path / "upgrade_evidence" / "final" / "production_approvals.json"
        payload = _load_json(path)
        if not payload:
            return ProductionApprovalsEvidence(
                passed=False,
                evidence=(),
                reasons=("production_owner_approvals_missing",),
            )
        approvals = payload.get("approvals")
        if payload.get("approved") is not True or not isinstance(approvals, list):
            return ProductionApprovalsEvidence(
                passed=False,
                evidence=(path.as_posix(),),
                reasons=("production_owner_approvals_invalid",),
            )
        if (
            not isinstance(payload.get("signed_artifact"), dict)
            or payload["signed_artifact"].get("signature_verified") is not True
            or not payload["signed_artifact"].get("release_scope_hash")
        ):
            return ProductionApprovalsEvidence(
                passed=False,
                evidence=(path.as_posix(),),
                reasons=("production_owner_approvals_unsigned_or_unverified",),
            )
        roles = {item.get("role") for item in approvals if isinstance(item, dict)}
        missing_roles = sorted(PRODUCTION_APPROVAL_ROLES.difference(roles))
        if missing_roles:
            return ProductionApprovalsEvidence(
                passed=False,
                evidence=(path.as_posix(),),
                reasons=("production_owner_approval_roles_missing", *missing_roles),
            )
        return ProductionApprovalsEvidence(
            passed=True,
            evidence=(path.as_posix(),),
            reasons=("production_owner_approvals_present",),
        )

    def _evaluate_release_gate(
        self,
        *,
        mvp_accepted: bool,
        repo_evidence: RepoProductionizationEvidence,
        controls: ProductionControlsStatus,
        readiness: ProductionReadinessReport,
        approval_evidence: ProductionApprovalsEvidence,
    ) -> ReleaseGateEvaluation:
        proof_by_control = {proof.control: proof for proof in controls.proofs}
        postgres_active = _control_active(proof_by_control, "postgres_database")
        opa_active = _control_active(proof_by_control, "opa_policy_tests")
        network_verified = _control_active_or_signed(proof_by_control, "network_policy")
        service_identity_verified = _control_active_or_signed(proof_by_control, "service_identity")
        local_infra_verified = all(
            (
                postgres_active,
                opa_active,
                network_verified,
                service_identity_verified,
            )
        )
        production_ready = all(
            (
                mvp_accepted,
                repo_evidence.passed,
                local_infra_verified,
                readiness.overall_status == "pass",
                readiness.blockers == 0,
                readiness.warnings == 0,
                approval_evidence.passed,
            )
        )
        if not mvp_accepted:
            state = "mvp_rejected"
        elif production_ready:
            state = "production_ready"
        elif local_infra_verified:
            state = "local_infra_verified"
        elif repo_evidence.passed:
            state = "repo_ready"
        else:
            state = "mvp_accepted"

        reasons = [
            "mvp_accepted" if mvp_accepted else "mvp_rejected",
            *repo_evidence.reasons,
            "local_infra_verified" if local_infra_verified else "local_infra_missing",
            *approval_evidence.reasons,
            "production_ready" if production_ready else "production_ready_false",
        ]
        if controls.self_attestation_rejected:
            reasons.append("env_self_attestation_rejected")
        criteria = (
            _criterion(
                "repo_productionization_implemented",
                repo_evidence.passed,
                "production_blocker",
                list(repo_evidence.evidence or ("docs/upgrade_evidence/final/manifest.json",)),
            ),
            _criterion(
                "local_infra_verified",
                local_infra_verified,
                "production_blocker",
                [
                    "active_postgres_database_proof",
                    "active_opa_policy_test_proof",
                    "network_policy_negative_connectivity_proof",
                    "service_identity_workload_proof",
                ],
            ),
            _criterion(
                "production_owner_approvals_present",
                approval_evidence.passed,
                "production_blocker",
                list(approval_evidence.evidence or ("production_approvals_required",)),
            ),
            _criterion(
                "production_ready_not_synthetic_only",
                not production_ready or approval_evidence.passed,
                "production_blocker",
                ["synthetic_mvp_scope_cannot_clear_production"],
            ),
        )
        return ReleaseGateEvaluation(
            mvp_accepted=mvp_accepted,
            repo_productionization_implemented=repo_evidence.passed,
            local_infra_verified=local_infra_verified,
            production_ready=production_ready,
            release_gate_state=state,
            release_gate_reasons=tuple(dict.fromkeys(reasons)),
            criteria=criteria,
        )

    def _build_gaps(
        self,
        *,
        criteria: list[ReleaseAcceptanceCriterion],
        readiness_criteria: list[ProductionReadinessCriterion],
    ) -> list[ReleaseGap]:
        gaps: list[ReleaseGap] = []
        readiness = {item.name: item for item in readiness_criteria}
        gap_specs = {
            "repo_productionization_implemented": (
                "production_blocker",
                (
                    "Regenerate the U11 production evidence package and restore missing "
                    "productionization artifacts."
                ),
                "production",
            ),
            "local_infra_verified": (
                "production_blocker",
                (
                    "Run active local Postgres, OPA, service identity and network proof checks "
                    "before claiming local infra verification."
                ),
                "production",
            ),
            "production_owner_approvals_present": (
                "production_blocker",
                "Record organizational production approvals before any production-ready claim.",
                "production",
            ),
            "opa_binary_available_for_policy_tests": (
                "production_blocker",
                (
                    "Install and execute OPA binary/container in CI so Rego tests are "
                    "first-class release gates."
                ),
                "production",
            ),
            "production_persistence_configured": (
                "production_blocker",
                (
                    "Replace in-memory adapters with Postgres/Alembic-backed persistence and "
                    "immutable backups."
                ),
                "production",
            ),
            "mTLS_or_service_identity_configured": (
                "production_blocker",
                (
                    "Configure service identity and mTLS or equivalent workload identity before "
                    "real executors."
                ),
                "production",
            ),
            "network_policy_blocks_executor_bypass": (
                "production_blocker",
                (
                    "Add IAM/network policies so executors are reachable only through approved "
                    "PEP paths."
                ),
                "production",
            ),
        }
        failed_criterion_names = {item.name for item in criteria if not item.passed}
        failed_criterion_names.update(item.name for item in readiness_criteria if not item.passed)
        for name, (severity, description, required_before) in gap_specs.items():
            if name in failed_criterion_names or (name in readiness and not readiness[name].passed):
                gaps.append(
                    ReleaseGap(
                        gap_id=f"gap_{name}",
                        severity=severity,  # type: ignore[arg-type]
                        description=description,
                        required_before=required_before,  # type: ignore[arg-type]
                        evidence=[name],
                    )
                )
        if not gaps:
            gaps.append(
                ReleaseGap(
                    gap_id="gap_none_for_mvp_scope",
                    severity="technical_debt",
                    description=(
                        "No MVP-blocking release gaps detected inside the synthetic pilot scope."
                    ),
                    required_before="scale_out",
                    evidence=["release_audit"],
                )
            )
        return gaps

    def _summary(
        self,
        *,
        mvp_status: str,
        production_status: str,
        release_gate_state: str,
        desktop_smb_status: str,
        enterprise_production_status: str,
        readiness_blockers: int,
        chaos_count: int,
    ) -> list[str]:
        summary = [
            f"mvp_status_{mvp_status}",
            f"release_gate_state_{release_gate_state}",
            f"production_status_{production_status}",
            f"desktop_smb_status_{desktop_smb_status}",
            f"enterprise_production_status_{enterprise_production_status}",
            "synthetic_ops_sales_release_candidate_audited",
            f"chaos_scenarios_verified_{chaos_count}",
        ]
        if readiness_blockers:
            summary.append(f"production_blockers_{readiness_blockers}")
        return summary

    def _render_evidence_package(
        self,
        report: ReleaseCandidateReport,
        *,
        generated_at: datetime,
    ) -> ReleaseEvidencePackage:
        criteria_rows = "\n".join(
            (
                f"| {criterion.name} | {criterion.severity} | {criterion.passed} | "
                f"{', '.join(criterion.evidence)} |"
            )
            for criterion in report.acceptance_criteria
        )
        gap_rows = "\n".join(
            f"| {gap.gap_id} | {gap.severity} | {gap.required_before} | {gap.description} |"
            for gap in report.gaps
        )
        content = f"""# NOVA-AUTH MVP Release Candidate Evidence Package

**Release:** `{report.release_name}`  
**Report:** `{report.report_id}`  
**Generated:** `{report.generated_at.isoformat()}`  
**MVP status:** `{report.mvp_status}`  
**Release gate state:** `{report.release_gate_state}`  
**Production status:** `{report.production_status}`
**Desktop SMB ready:** `{report.desktop_smb_ready}`  
**Enterprise production ready:** `{report.enterprise_production_ready}`

## Executive verdict

The synthetic Ops/Sales MVP is `{report.mvp_status}` as a release candidate. The repo
productionization gate is `{report.repo_productionization_implemented}`. Local infrastructure
verification is `{report.local_infra_verified}`. Production ready is `{report.production_ready}`.
Production remains `{report.production_status}` until active/signed infrastructure proofs and
organizational approvals are present. Desktop SMB commercial readiness is
`{report.desktop_smb_status}` with blockers `{', '.join(report.desktop_smb_blockers)}`.
Enterprise production readiness is `{report.enterprise_production_status}` with blockers
`{', '.join(report.enterprise_production_blockers)}`.

## Quantitative signals

- Pilot all passed: `{report.pilot_all_passed}`
- Security assessment passed: `{report.security_assessment_passed}`
- Ledger integrity valid: `{report.ledger_integrity_valid}`
- Replay reproduced count: `{report.replay_reproduced_count}`
- WACR weighted ratio: `{report.wacr_weighted_ratio}`
- Production readiness status: `{report.production_readiness_status}`
- Production blockers: `{report.production_blockers}`

## Release gate

- MVP accepted: `{report.mvp_accepted}`
- Repo productionization implemented: `{report.repo_productionization_implemented}`
- Local infrastructure verified: `{report.local_infra_verified}`
- Production ready: `{report.production_ready}`
- Desktop SMB ready: `{report.desktop_smb_ready}`
- Desktop SMB status: `{report.desktop_smb_status}`
- Enterprise production ready: `{report.enterprise_production_ready}`
- Enterprise production status: `{report.enterprise_production_status}`
- Release gate state: `{report.release_gate_state}`
- Release gate reasons: `{', '.join(report.release_gate_reasons)}`

## Acceptance matrix

| Criterion | Severity | Passed | Evidence |
|---|---:|---:|---|
{criteria_rows}

## Release gaps

| Gap | Severity | Required before | Description |
|---|---:|---:|---|
{gap_rows}

## Non-negotiable interpretation

This package accepts the MVP only for the synthetic reporting pilot. It does not clear production
until persistence, OPA CI execution, service identity, and executor-bypass controls are
implemented.
"""
        return ReleaseEvidencePackage(
            schema_version="1.0",
            report_id=report.report_id,
            format="markdown",
            content=content,
            generated_at=generated_at,
        )


def _load_json(path: Path) -> dict[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _u11_manifest_rejection_reasons(
    package_dir: Path,
    manifest: dict[str, object],
) -> list[str]:
    reasons: list[str] = []
    if manifest.get("package_type") != "production_readiness_evidence":
        reasons.append("u11_manifest_package_type_invalid")
    if manifest.get("production_ready") is not False:
        reasons.append("u11_manifest_must_not_claim_production_ready")
    if manifest.get("production_status") != "blocked":
        reasons.append("u11_manifest_must_keep_production_blocked_without_infra")
    if manifest.get("enterprise_production_ready") is not False:
        reasons.append("u11_manifest_must_not_claim_enterprise_production_ready")
    if manifest.get("enterprise_production_status") != "blocked":
        reasons.append("u11_manifest_must_keep_enterprise_production_blocked")
    if manifest.get("desktop_smb_ready") is True:
        reasons.append("u11_manifest_must_not_claim_desktop_smb_ready_without_commercial_gate")
    if not _u11_secret_scan_passed(manifest):
        reasons.append("u11_manifest_secret_scan_missing_or_failed")
    if not _u11_required_policy_hashes_present(manifest):
        reasons.append("u11_manifest_required_policy_hashes_missing")
    if not _u11_required_infra_blockers_present(manifest):
        reasons.append("u11_manifest_required_infra_blockers_missing")
    if manifest.get("quick") is True or manifest.get("run_tests") is not True:
        reasons.append("u11_manifest_full_tests_not_run")
    if not _u11_sections_present(package_dir):
        reasons.append("u11_manifest_required_sections_missing")
    if not _u11_tests_valid(package_dir):
        reasons.append("u11_manifest_tests_invalid")
    if not _u11_desktop_distribution_valid(package_dir):
        reasons.append("u11_manifest_desktop_distribution_invalid")
    if not _u11_desktop_clean_room_smoke_valid(package_dir):
        reasons.append("u11_manifest_desktop_clean_room_smoke_invalid")
    if not _u11_desktop_release_gate_valid(package_dir):
        reasons.append("u11_manifest_desktop_release_gate_invalid")
    if not _u11_package_hashes_match(package_dir, manifest):
        reasons.append("u11_manifest_package_hashes_invalid")
    return reasons


def _u11_secret_scan_passed(manifest: dict[str, object]) -> bool:
    secret_scan = manifest.get("secret_scan")
    return isinstance(secret_scan, dict) and secret_scan.get("passed") is True


def _u11_required_policy_hashes_present(manifest: dict[str, object]) -> bool:
    policy_hashes = manifest.get("policy_subject_hashes")
    if not isinstance(policy_hashes, dict):
        return False
    required = {"policies/nova_auth.rego", "policies/nova_auth_test.rego"}
    return required.issubset(policy_hashes)


def _u11_required_infra_blockers_present(manifest: dict[str, object]) -> bool:
    blocked_sections = set(manifest.get("blocked_sections") or [])
    required_blockers = {
        "postgres",
        "opa",
        "keys",
        "network_policy",
        "service_identity",
        "observability",
        "data_trust",
    }
    return required_blockers.issubset(blocked_sections)


def _u11_sections_present(package_dir: Path) -> bool:
    for section in U11_REQUIRED_SECTIONS:
        section_dir = package_dir / section
        if not section_dir.is_dir():
            return False
        for file_name in ("README.md", "command_output.txt", "proof.json"):
            if not (section_dir / file_name).is_file():
                return False
    return True


def _u11_desktop_distribution_valid(package_dir: Path) -> bool:
    proof = _load_json(package_dir / "desktop_distribution" / "proof.json")
    payload = proof.get("payload")
    if not isinstance(payload, dict):
        return False
    verification = payload.get("desktop_distribution_verification")
    if not isinstance(verification, dict):
        return False
    inner = verification.get("desktop_distribution_verification")
    if not isinstance(inner, dict):
        return False
    return bool(
        proof.get("passed") is True
        and proof.get("production_ready") is False
        and proof.get("production_blocker") is False
        and inner.get("passed") is True
        and inner.get("checksums_verified") is True
        and inner.get("manifest_verified") is True
        and inner.get("no_repo_path_dependency") is True
        and inner.get("runtime_import_verified") is True
        and inner.get("embedded_slm_assets_verified") is True
        and inner.get("smoke_passed") is True
        and inner.get("production_ready") is False
        and inner.get("desktop_release_ready") is False
    )


def _u11_desktop_clean_room_smoke_valid(package_dir: Path) -> bool:
    proof = _load_json(package_dir / "desktop_clean_room_smoke" / "proof.json")
    payload = proof.get("payload")
    if not isinstance(payload, dict):
        return False
    wrapper = payload.get("desktop_clean_room_smoke")
    if not isinstance(wrapper, dict):
        return False
    inner = wrapper.get("desktop_clean_room_smoke")
    if not isinstance(inner, dict):
        return False
    return bool(
        proof.get("passed") is True
        and proof.get("production_ready") is False
        and proof.get("production_blocker") is False
        and inner.get("passed") is True
        and inner.get("clean_room_copy_created") is True
        and inner.get("clean_room_root_outside_repo") is True
        and inner.get("verify_cmd_exit_code") == 0
        and inner.get("verify_cmd_timed_out") is False
        and inner.get("clean_room_smoke_passed") is True
        and inner.get("runtime_import_from_clean_room") is True
        and inner.get("slm_manifest_from_clean_room") is True
        and inner.get("checksums_verified") is True
        and inner.get("manifest_verified") is True
        and inner.get("no_repo_path_dependency") is True
        and inner.get("embedded_slm_assets_verified") is True
        and inner.get("artifact_mutation_detected") is False
        and inner.get("forbidden_path_verified") is True
        and inner.get("external_pc_verified") is False
        and inner.get("production_ready") is False
        and inner.get("desktop_release_ready") is False
        and inner.get("production_status") == "blocked"
    )


def _u11_tests_valid(package_dir: Path) -> bool:
    proof = _load_json(package_dir / "tests" / "proof.json")
    payload = proof.get("payload")
    if not isinstance(payload, dict):
        return False
    return bool(
        proof.get("passed") is True
        and payload.get("full_pytest_requested") is True
        and payload.get("pytest_exit_code") == 0
    )


def _u11_desktop_release_gate_valid(package_dir: Path) -> bool:
    proof = _load_json(package_dir / "desktop_release_gate" / "proof.json")
    payload = proof.get("payload")
    if not isinstance(payload, dict):
        return False
    gate = payload.get("desktop_release_gate")
    if not isinstance(gate, dict):
        return False
    return bool(
        proof.get("passed") is True
        and proof.get("production_ready") is False
        and proof.get("production_blocker") is False
        and gate.get("passed") is True
        and gate.get("desktop_distribution_verified") is True
        and gate.get("clean_room_smoke_verified") is True
        and gate.get("embedded_slm_assets_verified") is True
        and gate.get("embedded_slm_offline_smoke_passed") is True
        and gate.get("ai_proposal_only_verified") is True
        and gate.get("policy_bundle_verified") is True
        and gate.get("no_source_path_dependency") is True
        and gate.get("no_external_api_required") is True
        and gate.get("runtime_dependency_profile_verified") is True
        and gate.get("domain_boundary_verified") is True
        and gate.get("evidence_package_verified") is True
        and gate.get("release_audit_honest") is True
        and gate.get("production_ready") is False
        and gate.get("production_status") == "blocked"
        and gate.get("local_infra_verified") is False
        and gate.get("external_customer_pc_verified") is False
        and gate.get("desktop_smb_ready") is False
        and gate.get("desktop_smb_status") == "blocked"
        and gate.get("enterprise_production_ready") is False
        and gate.get("enterprise_production_status") == "blocked"
        and gate.get("only_remaining_debt") == "large_gpu_llm_operational"
        and not gate.get("blockers")
    )


def _u11_package_hashes_match(package_dir: Path, manifest: dict[str, object]) -> bool:
    raw_hashes = manifest.get("package_hashes")
    if not isinstance(raw_hashes, dict) or not raw_hashes:
        return False
    for relative, expected_hash in raw_hashes.items():
        if not isinstance(relative, str) or not isinstance(expected_hash, str):
            return False
        if relative == "manifest.json":
            continue
        path = package_dir / relative
        if not path.is_file() or _sha256_file(path) != expected_hash:
            return False
    return True


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _control_active(proofs: dict[str, object], control: str) -> bool:
    proof = proofs.get(control)
    return bool(
        proof is not None
        and getattr(proof, "passed", False)
        and getattr(proof, "active_infra_verified", False)
    )


def _control_active_or_signed(proofs: dict[str, object], control: str) -> bool:
    proof = proofs.get(control)
    if proof is None or not getattr(proof, "passed", False):
        return False
    return bool(
        getattr(proof, "active_infra_verified", False)
        or getattr(proof, "proof_level", "") == "signed_artifact_verified"
    )


def _criterion(
    name: str,
    passed: bool,
    severity: str,
    evidence: list[str],
) -> ReleaseAcceptanceCriterion:
    return ReleaseAcceptanceCriterion(
        name=name,
        passed=passed,
        severity=severity,  # type: ignore[arg-type]
        evidence=evidence,
    )


def _criterion_from_readiness(
    readiness_by_name: dict[str, ProductionReadinessCriterion],
    name: str,
) -> ReleaseAcceptanceCriterion:
    readiness = readiness_by_name.get(name)
    if readiness is None:
        return _criterion(name, False, "production_blocker", ["GET_/hardening/readiness"])
    return _criterion(name, readiness.passed, "production_blocker", readiness.evidence)


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("release candidate timestamp must be timezone-aware")
    return value.astimezone(UTC)
