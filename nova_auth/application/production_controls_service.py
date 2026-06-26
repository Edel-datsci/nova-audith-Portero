from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from nova_auth.adapters.persistence.preflight import run_database_preflight
from nova_auth.adapters.security.network_policy import (
    NETWORK_POLICY_MANIFEST_PATHS,
    network_policy_subject_hashes,
    validate_executor_network_policy,
)
from nova_auth.adapters.security.opa_preflight import run_opa_policy_tests
from nova_auth.adapters.security.preflight_proofs import (
    PreflightProofCheck,
    sha256_file,
    verify_signed_preflight_artifact,
)
from nova_auth.adapters.security.service_identity import (
    ServiceIdentityConfig,
    verify_service_identity,
)
from nova_auth.adapters.security.workload_identity import (
    is_production_capable_service_identity_mode,
    verify_signed_workload_identity_artifact,
)
from nova_auth.domain.models import (
    NetworkPolicyValidationResult,
    ProductionControlProof,
    ProductionControlsStatus,
    ServiceIdentityProbeRequest,
    ServiceIdentityProbeResult,
)
from nova_auth.interfaces.http.config import Settings, load_settings


@dataclass
class ProductionControlsService:
    """Verifies production controls without accepting environment-variable self-attestation.

    A control can pass only by active verification in the current process or by a signed
    preflight artifact generated outside the application, typically in CI or a cluster
    probe job. Plain variables such as NOVA_AUTH_DB_AVAILABLE=true are deliberately
    treated as configuration hints, not proof.
    """

    network_policy_path: Path = Path("deploy/k8s/networkpolicy.yaml")
    network_policy_manifest_paths: tuple[Path, ...] = NETWORK_POLICY_MANIFEST_PATHS
    policies_dir: Path = Path("policies")
    _last_service_identity_probe_at: datetime | None = field(default=None, init=False, repr=False)
    _last_service_identity_probe_service_id: str | None = field(default=None, init=False, repr=False)

    def status(self, *, checked_at: datetime | None = None, settings: Settings | None = None) -> ProductionControlsStatus:
        now = _utc(checked_at)
        cfg = settings or load_settings(strict=False)
        policy_proof = self._verify_policy_tests(now=now, settings=cfg)
        database_proof = self._verify_database(now=now, settings=cfg)
        service_identity_proof = self._verify_service_identity_status(now=now, settings=cfg)
        network_policy_proof = self._verify_network_policy(now=now, settings=cfg)
        self_attestation_rejected = bool(
            cfg.db_available
            or cfg.opa_policy_tests_passed
            or cfg.network_policy_enforced
        ) and not all((policy_proof.passed, database_proof.passed, network_policy_proof.passed))
        reasons = [
            "postgres_active_or_signed_proof" if database_proof.passed else "postgres_proof_missing_or_invalid",
            "opa_policy_tests_active_or_signed_proof" if policy_proof.passed else "opa_policy_tests_proof_missing_or_invalid",
            "service_identity_active_or_signed_proof" if service_identity_proof.passed else "service_identity_proof_missing_or_invalid",
            "network_policy_active_or_signed_proof" if network_policy_proof.passed else "network_policy_proof_missing_or_invalid",
        ]
        if self_attestation_rejected:
            reasons.append("env_self_attestation_rejected")
        proofs = [
            self._to_model("opa_policy_tests", policy_proof, now),
            self._to_model("postgres_database", database_proof, now),
            self._to_model("service_identity", service_identity_proof, now),
            self._to_model("network_policy", network_policy_proof, now),
        ]
        return ProductionControlsStatus(
            schema_version="1.0",
            persistence_backend=cfg.persistence_backend,
            production_persistence_configured=database_proof.passed,
            opa_policy_tests_configured=(Path("policies/nova_auth.rego").exists() and Path("policies/nova_auth_test.rego").exists()),
            opa_policy_tests_passed_or_binary_present=policy_proof.passed,
            service_identity_required=cfg.require_service_identity,
            service_identity_configured=service_identity_proof.passed,
            network_policy_enforced=cfg.network_policy_enforced,
            network_policy_valid=network_policy_proof.passed,
            policy_proof_level=policy_proof.proof_level,
            database_proof_level=database_proof.proof_level,
            service_identity_proof_level=service_identity_proof.proof_level,
            network_policy_proof_level=network_policy_proof.proof_level,
            self_attestation_rejected=self_attestation_rejected,
            proofs=proofs,
            reasons=reasons,
            checked_at=now,
        )

    def validate_network_policy(self, *, validated_at: datetime | None = None) -> NetworkPolicyValidationResult:
        now = _utc(validated_at)
        check = validate_executor_network_policy(self.network_policy_manifest_paths)
        return NetworkPolicyValidationResult(
            schema_version="1.0",
            valid=check.valid,
            manifest_path=check.manifest_path,
            reasons=list(check.reasons),
            validated_at=now,
        )

    def verify_service_identity_probe(
        self,
        request: ServiceIdentityProbeRequest,
        *,
        verified_at: datetime | None = None,
        settings: Settings | None = None,
    ) -> ServiceIdentityProbeResult:
        now = _utc(verified_at)
        cfg = settings or load_settings(strict=False)
        if cfg.service_identity_mode != "hmac_shared_secret":
            return ServiceIdentityProbeResult(
                schema_version="1.0",
                accepted=False,
                service_id=request.service_id,
                reasons=["hmac_probe_not_valid_for_service_identity_mode"],
                verified_at=now,
            )
        verification = verify_service_identity(
            config=ServiceIdentityConfig(
                enabled=True,
                secret=cfg.service_identity_secret,
                allowed_service_ids=cfg.allowed_service_ids,
                max_skew_seconds=cfg.service_identity_max_skew_seconds,
            ),
            service_id=request.service_id,
            timestamp_raw=request.timestamp.isoformat(),
            signature=request.signature,
            method=request.method,
            path=request.path,
            now=now,
        )
        reasons = list(verification.reasons)
        if verification.accepted and not _strong_service_secret(cfg.service_identity_secret):
            verification = type(verification)(False, verification.service_id, tuple(reasons + ["service_identity_secret_too_weak"]))
            reasons = list(verification.reasons)
        if verification.accepted:
            self._last_service_identity_probe_at = now
            self._last_service_identity_probe_service_id = verification.service_id
        return ServiceIdentityProbeResult(
            schema_version="1.0",
            accepted=verification.accepted,
            service_id=verification.service_id,
            reasons=reasons,
            verified_at=now,
        )

    def _verify_policy_tests(self, *, now: datetime, settings: Settings) -> PreflightProofCheck:
        active = run_opa_policy_tests(self.policies_dir, timeout_seconds=20, allow_container=True)
        if active.passed:
            return PreflightProofCheck(
                True,
                "active_verified",
                active.reasons,
                (active.runner or "opa", " ".join(active.command)),
                active_infra_verified=True,
            )
        if active.active_infra_verified:
            return PreflightProofCheck(
                False,
                "active_failed",
                active.reasons,
                (active.runner or "opa", " ".join(active.command)),
                active_infra_verified=True,
            )
        required_hashes = {
            "policies/nova_auth.rego": sha256_file("policies/nova_auth.rego") if Path("policies/nova_auth.rego").exists() else "missing",
            "policies/nova_auth_test.rego": sha256_file("policies/nova_auth_test.rego") if Path("policies/nova_auth_test.rego").exists() else "missing",
        }
        proof = verify_signed_preflight_artifact(
            artifact_path=settings.policy_test_proof_path,
            public_key_path=settings.trusted_ci_public_key_path,
            expected_proof_type="opa_policy_tests",
            now=now,
            max_age_seconds=settings.preflight_artifact_max_age_seconds,
            required_subject_hashes=required_hashes,
        )
        if active.blocked_by_missing_infra and not proof.passed:
            proof = PreflightProofCheck(
                proof.passed,
                proof.proof_level,
                (*active.reasons, *proof.reasons),
                proof.evidence,
                blocked_by_missing_infra=True,
            )
        if settings.opa_policy_tests_passed and not proof.passed:
            return PreflightProofCheck(
                False,
                "self_attested_rejected",
                ("opa_policy_tests_env_self_attestation_rejected", *proof.reasons),
                proof.evidence,
                blocked_by_missing_infra=proof.blocked_by_missing_infra,
            )
        return proof

    def _verify_database(self, *, now: datetime, settings: Settings) -> PreflightProofCheck:
        if settings.persistence_backend == "postgres" and settings.database_url.startswith(("postgresql://", "postgresql+psycopg://")):
            active = run_database_preflight(
                settings.database_url,
                checked_at=now,
                connect_timeout_seconds=settings.db_connect_timeout_seconds,
                statement_timeout_ms=settings.db_statement_timeout_ms,
            )
            if active.passed:
                return PreflightProofCheck(
                    True,
                    "active_verified",
                    active.reasons,
                    (
                        f"proof_level:{active.proof_level}",
                        f"db_backend:{active.db_backend}",
                        f"migration_head:{active.migration_head}",
                        f"transaction_smoke_test:{active.transaction_smoke_test}",
                    ),
                    active_infra_verified=True,
                )
        proof = verify_signed_preflight_artifact(
            artifact_path=settings.database_proof_path,
            public_key_path=settings.trusted_ci_public_key_path,
            expected_proof_type="postgres_database",
            now=now,
            max_age_seconds=settings.preflight_artifact_max_age_seconds,
        )
        if settings.persistence_backend == "postgres":
            active = run_database_preflight(
                settings.database_url,
                checked_at=now,
                connect_timeout_seconds=settings.db_connect_timeout_seconds,
                statement_timeout_ms=settings.db_statement_timeout_ms,
            )
            if not proof.passed:
                proof = PreflightProofCheck(
                    proof.passed,
                    proof.proof_level,
                    (*active.reasons, *proof.reasons),
                    proof.evidence,
                    blocked_by_missing_infra=active.blocked_by_missing_infra,
                )
        if settings.db_available and not proof.passed:
            return PreflightProofCheck(
                False,
                "self_attested_rejected",
                ("db_available_env_self_attestation_rejected", *proof.reasons),
                proof.evidence,
                blocked_by_missing_infra=proof.blocked_by_missing_infra,
            )
        return proof

    def _verify_network_policy(self, *, now: datetime, settings: Settings) -> PreflightProofCheck:
        manifest = validate_executor_network_policy(self.network_policy_manifest_paths)
        if not manifest.valid:
            return PreflightProofCheck(False, "active_failed", manifest.reasons, (manifest.manifest_path,))
        required_hashes = network_policy_subject_hashes(self.network_policy_manifest_paths)
        proof = verify_signed_preflight_artifact(
            artifact_path=settings.network_policy_proof_path,
            public_key_path=settings.trusted_ci_public_key_path,
            expected_proof_type="network_policy_negative_connectivity",
            now=now,
            max_age_seconds=settings.preflight_artifact_max_age_seconds,
            required_subject_hashes=required_hashes,
        )
        if not proof.passed and proof.proof_level == "none":
            proof = PreflightProofCheck(
                proof.passed,
                proof.proof_level,
                proof.reasons,
                proof.evidence,
                blocked_by_missing_infra=True,
            )
        if settings.network_policy_enforced and not proof.passed:
            return PreflightProofCheck(
                False,
                "self_attested_rejected",
                ("network_policy_env_self_attestation_rejected", *proof.reasons),
                proof.evidence,
                blocked_by_missing_infra=proof.blocked_by_missing_infra,
            )
        return proof

    def _verify_service_identity_status(self, *, now: datetime, settings: Settings) -> PreflightProofCheck:
        if not settings.require_service_identity:
            return PreflightProofCheck(False, "none", ("service_identity_not_required",), ())
        if settings.service_identity_mode == "none":
            return PreflightProofCheck(
                False,
                "config_only",
                ("service_identity_mode_none",),
                (),
            )
        if settings.service_identity_mode == "hmac_shared_secret":
            reasons = ["hmac_shared_secret_not_production_workload_identity"]
            evidence: tuple[str, ...] = ()
            if self._last_service_identity_probe_at is not None:
                age = abs((now - self._last_service_identity_probe_at).total_seconds())
                if age <= settings.preflight_artifact_max_age_seconds:
                    service_id = self._last_service_identity_probe_service_id or "unknown"
                    reasons.append("service_identity_recent_hmac_challenge_verified")
                    evidence = (service_id,)
            if not _strong_service_secret(settings.service_identity_secret):
                reasons.append("service_identity_secret_missing_or_weak")
            if not settings.allowed_service_ids:
                reasons.append("service_identity_allowed_services_missing")
            return PreflightProofCheck(
                False,
                "config_only",
                tuple(reasons),
                evidence,
            )
        if is_production_capable_service_identity_mode(settings.service_identity_mode):
            proof = verify_signed_workload_identity_artifact(
                artifact_path=settings.service_identity_proof_path,
                public_key_path=settings.trusted_ci_public_key_path,
                expected_mode=settings.service_identity_mode,
                allowed_service_ids=settings.allowed_service_ids,
                allowed_spiffe_ids=settings.spiffe_allowed_ids,
                now=now,
                max_age_seconds=settings.preflight_artifact_max_age_seconds,
            )
            if not proof.passed and proof.proof_level == "none":
                return PreflightProofCheck(
                    proof.passed,
                    proof.proof_level,
                    proof.reasons,
                    proof.evidence,
                    blocked_by_missing_infra=True,
                )
            return proof
        return PreflightProofCheck(
            False,
            "active_failed",
            ("service_identity_mode_unknown",),
            (),
        )

    @staticmethod
    def _to_model(control: str, proof: PreflightProofCheck, checked_at: datetime) -> ProductionControlProof:
        return ProductionControlProof(
            schema_version="1.0",
            control=control,  # type: ignore[arg-type]
            passed=proof.passed,
            proof_level=proof.proof_level,
            repo_implemented=proof.repo_implemented,
            active_infra_verified=proof.active_infra_verified,
            blocked_by_missing_infra=proof.blocked_by_missing_infra,
            evidence=list(proof.evidence),
            reasons=list(proof.reasons),
            checked_at=checked_at,
        )


def _strong_service_secret(secret: str) -> bool:
    value = secret.strip()
    lowered = value.lower()
    if len(value) < 32:
        return False
    weak_tokens = ("test", "secret", "changeme", "password", "dev", "local")
    if any(token in lowered for token in weak_tokens):
        return False
    if len(set(value)) < 8:
        return False
    return True


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("production-controls timestamp must be timezone-aware")
    return value.astimezone(UTC)
