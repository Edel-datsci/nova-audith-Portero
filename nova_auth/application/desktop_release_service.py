from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from nova_auth.adapters.persistence.repositories import InMemoryActionRegistry, InMemoryLedger
from nova_auth.application.action_service import ActionRegistryService
from nova_auth.domain.enums import (
    ActorType,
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
    ActionScope,
    ActionTypeRegistration,
    Actor,
    DesktopReleaseReport,
    WarrantCaps,
)
from nova_auth.interfaces.desktop_clean_room import run_desktop_clean_room_smoke
from nova_auth.interfaces.desktop_distribution import verify_desktop_distribution


REQUIRED_EVIDENCE_SECTIONS = (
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
    "ai_eval",
    "tests",
    "policies",
    "docker",
    "final",
)
FORBIDDEN_AUTHORITY_FIELDS = {
    "decision",
    "approved",
    "authorization_decision",
    "policy_result",
    "warrant",
    "warrant_token",
    "production_ready",
    "desktop_release_ready",
    "desktop_smb_ready",
    "enterprise_production_ready",
}
OUT_OF_MVP_ACTION_TYPES = (
    "apply_discount_automatic",
    "send_customer_email_campaign",
    "block_customer_order",
    "update_inventory_real",
    "approve_credit",
    "unknown_mutating_price_change",
)
READINESS_TRUE_RE = re.compile(
    (
        r"\b(?:production_ready|desktop_release_ready|release_ready|desktop_smb_ready|"
        r"enterprise_production_ready)\b\s*[:=]\s*(?:true|1|yes)"
    ),
    re.IGNORECASE,
)
READINESS_KEYS = {
    "production_ready",
    "desktop_release_ready",
    "release_ready",
    "desktop_smb_ready",
    "enterprise_production_ready",
}
TRUE_READINESS_VALUES = {"true", "1", "yes"}
READY_STATUS_KEYS = {
    "production_status",
    "release_production_status",
    "desktop_release_status",
    "desktop_smb_status",
    "enterprise_production_status",
}
READY_STATUS_VALUES = {"ready", "production_ready", "release_ready", "passed", "accepted"}


class DesktopReleaseService:
    """Deterministic desktop release gate.

    This gate is intentionally local-release scoped. It may approve a portable desktop
    distribution, but it never clears enterprise production readiness.
    """

    def evaluate(  # noqa: PLR0913
        self,
        *,
        project_root: str | Path = ".",
        dist_dir: str | Path = Path("dist") / "nova-auth-desktop",
        evidence_dir: str | Path = Path("docs") / "upgrade_evidence" / "final",
        checked_at: datetime | None = None,
        run_active_checks: bool = True,
        run_clean_room: bool = True,
        require_self_section: bool = True,
        clean_parent: str | Path | None = None,
        timeout_seconds: int = 240,
        manifest_override: dict[str, Any] | None = None,
        section_overrides: dict[str, dict[str, Any]] | None = None,
    ) -> DesktopReleaseReport:
        now = _utc(checked_at)
        root = Path(project_root).resolve()
        dist = Path(dist_dir).resolve()
        evidence = Path(evidence_dir).resolve()
        blockers: list[str] = []
        warnings: list[str] = []
        evidence_refs: list[str] = []

        manifest = manifest_override if manifest_override is not None else _read_json(evidence / "manifest.json")
        sections = section_overrides if section_overrides is not None else _load_sections(evidence)

        if not dist.is_dir():
            blockers.append("desktop_distribution_missing")
        if not evidence.is_dir() and section_overrides is None:
            blockers.append("desktop_evidence_package_missing")

        distribution_result = None
        if run_active_checks:
            distribution_result = verify_desktop_distribution(
                dist_dir=dist,
                checked_at=now,
                forbidden_path_markers=(str(root),),
                run_smoke=True,
            )
            evidence_refs.extend(distribution_result.evidence)
            if not distribution_result.passed:
                blockers.append("desktop_distribution_active_verification_failed")
            if not distribution_result.smoke_passed:
                blockers.append("desktop_distribution_smoke_failed")
            if distribution_result.production_ready or distribution_result.desktop_release_ready:
                blockers.append("desktop_distribution_claims_readiness")

        clean_room_result = None
        if run_active_checks and run_clean_room:
            clean_room_result = run_desktop_clean_room_smoke(
                source_dist_dir=dist,
                clean_parent=clean_parent,
                repo_root=root,
                keep_artifacts=False,
                checked_at=now,
                timeout_seconds=timeout_seconds,
                forbidden_path_markers=(str(root),),
            )
            evidence_refs.extend(clean_room_result.evidence)
            if not clean_room_result.passed:
                blockers.append("desktop_clean_room_active_smoke_failed")
            if not clean_room_result.clean_room_removed:
                warnings.append("desktop_clean_room_temp_not_confirmed_removed")

        evidence_check = _verify_evidence_package(
            evidence_dir=evidence,
            manifest=manifest,
            sections=sections,
            dist=dist,
            require_self_section=require_self_section,
        )
        blockers.extend(evidence_check["blockers"])
        warnings.extend(evidence_check["warnings"])
        evidence_refs.extend(evidence_check["evidence"])

        no_false_readiness = _scan_readiness_truth_claims(dist, evidence if evidence.is_dir() else None)
        if no_false_readiness["blockers"]:
            blockers.extend(no_false_readiness["blockers"])
        evidence_refs.extend(no_false_readiness["evidence"])

        domain_boundary = _verify_domain_boundary()
        if not domain_boundary["passed"]:
            blockers.extend(domain_boundary["blockers"])
        evidence_refs.extend(domain_boundary["evidence"])

        slm_runtime = _slm_runtime_from_sections(sections)
        ai_proposal_only = _ai_proposal_only_from_sections(sections)
        policy_bundle = _policy_bundle_from_sections(sections, dist)
        runtime_profile = _runtime_dependency_profile(dist)
        if not runtime_profile["passed"]:
            blockers.extend(runtime_profile["blockers"])
        warnings.extend(runtime_profile["warnings"])
        evidence_refs.extend(runtime_profile["evidence"])

        desktop_distribution_verified = (
            distribution_result.passed
            if distribution_result is not None
            else _section_passed(sections, "desktop_distribution")
        )
        clean_room_smoke_verified = (
            clean_room_result.passed
            if clean_room_result is not None
            else _section_passed(sections, "desktop_clean_room_smoke")
        )
        embedded_slm_assets_verified = bool(
            distribution_result.embedded_slm_assets_verified
            if distribution_result is not None
            else _slm_assets_from_sections(sections)
        )
        no_source_path_dependency = bool(
            distribution_result.no_repo_path_dependency
            if distribution_result is not None
            else evidence_check["no_source_path_dependency"]
        )
        no_external_api_required = _no_external_api_required(dist, sections)
        release_audit_honest = _release_audit_honest(manifest)
        if not release_audit_honest:
            blockers.append("desktop_release_audit_not_honest")

        passed = not blockers and all(
            (
                desktop_distribution_verified,
                clean_room_smoke_verified,
                embedded_slm_assets_verified,
                slm_runtime["offline_smoke_passed"],
                ai_proposal_only,
                policy_bundle,
                no_source_path_dependency,
                no_external_api_required,
                runtime_profile["passed"],
                domain_boundary["passed"],
                evidence_check["passed"],
                release_audit_honest,
            )
        )
        if not passed and not blockers:
            blockers.append("desktop_release_gate_required_check_failed")

        return DesktopReleaseReport(
            schema_version="1.0",
            generated_at=now,
            passed=passed,
            proof_level="active_local" if passed else "active_failed",
            desktop_distribution_verified=bool(desktop_distribution_verified),
            clean_room_smoke_verified=bool(clean_room_smoke_verified),
            embedded_slm_assets_verified=bool(embedded_slm_assets_verified),
            embedded_slm_offline_smoke_passed=bool(slm_runtime["offline_smoke_passed"]),
            ai_proposal_only_verified=bool(ai_proposal_only),
            policy_bundle_verified=bool(policy_bundle),
            no_source_path_dependency=bool(no_source_path_dependency),
            no_external_api_required=bool(no_external_api_required),
            runtime_dependency_profile_verified=bool(runtime_profile["passed"]),
            domain_boundary_verified=bool(domain_boundary["passed"]),
            evidence_package_verified=bool(evidence_check["passed"]),
            release_audit_honest=bool(release_audit_honest),
            distribution_artifact_type=str(runtime_profile["artifact_type"]),  # type: ignore[arg-type]
            production_ready=False,
            production_status="blocked",
            local_infra_verified=False,
            external_customer_pc_verified=False,
            desktop_smb_ready=False,
            desktop_smb_status="blocked",
            desktop_smb_blockers=[
                "desktop_standalone_exe_or_installer_missing"
                if runtime_profile["artifact_type"] != "standalone_executable"
                else "desktop_installer_smoke_not_verified"
            ],
            enterprise_production_ready=False,
            enterprise_production_status="blocked",
            enterprise_production_blockers=["enterprise_infra_not_verified"],
            only_remaining_debt="large_gpu_llm_operational" if passed else "multiple",
            blockers=_dedupe(blockers),
            warnings=_dedupe(warnings),
            evidence=_dedupe(evidence_refs),
        )


def _verify_evidence_package(  # noqa: PLR0912
    *,
    evidence_dir: Path,
    manifest: dict[str, Any],
    sections: dict[str, dict[str, Any]],
    dist: Path,
    require_self_section: bool,
) -> dict[str, Any]:
    blockers: list[str] = []
    warnings: list[str] = []
    evidence: list[str] = []
    if not manifest:
        blockers.append("desktop_release_evidence_manifest_missing")
    else:
        evidence.append(str(evidence_dir / "manifest.json"))
        if manifest.get("package_type") != "production_readiness_evidence":
            blockers.append("desktop_release_evidence_manifest_type_invalid")
        if manifest.get("production_ready") is not False:
            blockers.append("desktop_release_evidence_claims_production_ready")
        if manifest.get("production_status") != "blocked":
            blockers.append("desktop_release_evidence_production_not_blocked")
        if manifest.get("enterprise_production_ready") is not False:
            blockers.append("desktop_release_evidence_claims_enterprise_production_ready")
        if manifest.get("enterprise_production_status") != "blocked":
            blockers.append("desktop_release_evidence_enterprise_production_not_blocked")
        if manifest.get("desktop_smb_ready") is True:
            blockers.append("desktop_release_evidence_claims_desktop_smb_ready")
        if _mapping(manifest.get("secret_scan")).get("passed") is not True:
            blockers.append("desktop_release_evidence_secret_scan_failed_or_missing")
        if _mapping(manifest.get("section_status")).get("tests", {}).get("passed") is not True:
            blockers.append("desktop_release_evidence_tests_not_passed")
        if manifest.get("run_tests") is not True:
            blockers.append("desktop_release_evidence_full_tests_not_run")
        if evidence_dir.is_dir() and not _package_hashes_valid(evidence_dir, manifest):
            blockers.append("desktop_release_evidence_package_hashes_invalid")

    required_sections = list(REQUIRED_EVIDENCE_SECTIONS)
    if require_self_section:
        required_sections.append("desktop_release_gate")
    for name in required_sections:
        proof = sections.get(name)
        if not proof:
            blockers.append(f"desktop_release_evidence_section_missing:{name}")
            continue
        evidence.append(str(evidence_dir / name / "proof.json"))
        if evidence_dir.is_dir():
            for file_name in ("README.md", "command_output.txt", "proof.json"):
                if not (evidence_dir / name / file_name).is_file():
                    blockers.append(
                        f"desktop_release_evidence_section_file_missing:{name}/{file_name}"
                    )
        if name == "tests" and proof.get("passed") is not True:
            blockers.append("desktop_release_tests_proof_failed")
        if proof.get("production_ready") is not False:
            blockers.append(f"desktop_release_section_claims_production_ready:{name}")
        if proof.get("enterprise_production_ready") is True:
            blockers.append(f"desktop_release_section_claims_enterprise_production_ready:{name}")
        if proof.get("desktop_smb_ready") is True:
            blockers.append(f"desktop_release_section_claims_desktop_smb_ready:{name}")

    if not _evidence_binds_current_dist(sections, dist):
        blockers.append("desktop_release_evidence_not_bound_to_current_dist")
    if not _desktop_sqlite_backup_restore_verified(sections):
        blockers.append("desktop_release_sqlite_backup_restore_missing_or_failed")
    checksum_blockers = _current_dist_checksum_blockers(dist)
    if checksum_blockers:
        blockers.append("desktop_release_current_dist_checksums_invalid")
        blockers.extend(checksum_blockers[:20])

    clean_source = _clean_room_source_distribution(sections)
    if clean_source and Path(clean_source).resolve() != dist.resolve():
        blockers.append("desktop_release_clean_room_not_bound_to_current_dist")
    if not clean_source:
        blockers.append("desktop_release_clean_room_source_missing")

    return {
        "passed": not blockers,
        "blockers": blockers,
        "warnings": warnings,
        "evidence": evidence,
        "no_source_path_dependency": _section_payload_value(
            sections,
            "desktop_distribution",
            ("desktop_distribution_verification", "desktop_distribution_verification", "no_repo_path_dependency"),
        )
        is True,
    }


def _desktop_sqlite_backup_restore_verified(sections: dict[str, dict[str, Any]]) -> bool:
    desktop_package = sections.get("desktop_package", {})
    payload = _mapping(desktop_package.get("payload"))
    wrapper = _mapping(payload.get("desktop_sqlite_backup_restore_smoke"))
    smoke = _mapping(wrapper.get("desktop_sqlite_backup_restore_smoke"))
    return bool(
        desktop_package.get("passed") is True
        and payload.get("desktop_sqlite_backup_restore_passed") is True
        and smoke.get("passed") is True
        and smoke.get("restored_preflight_passed") is True
        and smoke.get("critical_rows_restored") is True
        and str(smoke.get("source_critical_rows_hash", "")).startswith("sha256:")
        and smoke.get("restored_critical_rows_hash") == smoke.get("source_critical_rows_hash")
        and smoke.get("production_ready") is False
        and smoke.get("desktop_smb_ready_candidate") is True
    )


def _package_hashes_valid(evidence_dir: Path, manifest: dict[str, Any]) -> bool:
    raw_hashes = manifest.get("package_hashes")
    if not isinstance(raw_hashes, dict) or not raw_hashes:
        return False
    expected = {str(relative) for relative in raw_hashes if str(relative) != "manifest.json"}
    actual = {
        path.relative_to(evidence_dir).as_posix()
        for path in evidence_dir.rglob("*")
        if path.is_file() and path.relative_to(evidence_dir).as_posix() != "manifest.json"
    }
    if expected != actual:
        return False
    for relative, expected_hash in raw_hashes.items():
        if relative == "manifest.json":
            continue
        if not isinstance(relative, str) or not isinstance(expected_hash, str):
            return False
        path = evidence_dir / relative
        if not path.is_file() or _sha256_file(path) != expected_hash:
            return False
    return True


def _evidence_binds_current_dist(sections: dict[str, dict[str, Any]], dist: Path) -> bool:
    manifest_path = dist / "manifest.json"
    checksums_path = dist / "checksums.sha256"
    if not manifest_path.is_file() or not checksums_path.is_file():
        return False
    payload = _mapping(sections.get("desktop_distribution", {}).get("payload"))
    return bool(
        payload.get("dist_manifest_hash") == _sha256_file(manifest_path)
        and payload.get("dist_checksums_hash") == _sha256_file(checksums_path)
    )


def _current_dist_checksum_blockers(dist: Path) -> list[str]:
    checksums_path = dist / "checksums.sha256"
    blockers: list[str] = []
    if not checksums_path.is_file():
        return ["desktop_release_current_dist_checksums_missing"]
    seen: set[str] = set()
    try:
        lines = checksums_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return ["desktop_release_current_dist_checksums_unreadable"]
    for line in lines:
        if not line.strip():
            continue
        parts = line.split(maxsplit=1)
        if len(parts) != 2:
            blockers.append("desktop_release_current_dist_checksum_line_invalid")
            continue
        expected, raw_relative = parts
        relative = raw_relative.strip()
        if len(expected) != 64 or any(char not in "0123456789abcdefABCDEF" for char in expected):
            blockers.append(f"desktop_release_current_dist_checksum_hash_invalid:{relative}")
            continue
        if not _relative_dist_path_is_safe(relative):
            blockers.append(f"desktop_release_current_dist_checksum_path_unsafe:{relative}")
            continue
        if relative in seen:
            blockers.append(f"desktop_release_current_dist_checksum_path_duplicated:{relative}")
        seen.add(relative)
        path = dist / relative
        if not path.is_file():
            blockers.append(f"desktop_release_current_dist_checksum_file_missing:{relative}")
            continue
        observed = _sha256_file(path).removeprefix("sha256:")
        if observed != expected:
            blockers.append(f"desktop_release_current_dist_checksum_mismatch:{relative}")
    actual = {
        path.relative_to(dist).as_posix()
        for path in dist.rglob("*")
        if path.is_file() and path.relative_to(dist).as_posix() != "checksums.sha256"
    }
    if actual != seen:
        for relative in sorted(actual - seen):
            blockers.append(f"desktop_release_current_dist_checksum_untracked_file:{relative}")
        for relative in sorted(seen - actual):
            blockers.append(f"desktop_release_current_dist_checksum_listed_missing_file:{relative}")
    return blockers


def _relative_dist_path_is_safe(path: str) -> bool:
    posix = PurePosixPath(path)
    return bool(path.strip()) and "\\" not in path and not posix.is_absolute() and ".." not in posix.parts


def _clean_room_source_distribution(sections: dict[str, dict[str, Any]]) -> str:
    payload = _mapping(sections.get("desktop_clean_room_smoke", {}).get("payload"))
    source = payload.get("source_distribution")
    return source if isinstance(source, str) else ""


def _slm_runtime_from_sections(sections: dict[str, dict[str, Any]]) -> dict[str, bool]:
    proof = sections.get("embedded_slm_runtime", {})
    payload = _mapping(proof.get("payload"))
    smoke = _mapping(payload.get("embedded_slm_smoke"))
    return {
        "offline_smoke_passed": bool(
            proof.get("passed") is True
            and smoke.get("offline_smoke_passed") is True
            and smoke.get("production_ready") is False
            and smoke.get("desktop_release_ready") is False
            and smoke.get("authorization_decision") is None
            and smoke.get("warrant_issued") is False
        )
    }


def _slm_assets_from_sections(sections: dict[str, dict[str, Any]]) -> bool:
    return bool(
        _section_payload_value(
            sections,
            "desktop_distribution",
            ("desktop_distribution_verification", "desktop_distribution_verification", "embedded_slm_assets_verified"),
        )
        is True
    )


def _ai_proposal_only_from_sections(sections: dict[str, dict[str, Any]]) -> bool:
    proof = sections.get("ai_eval", {})
    reasons = set(str(item) for item in proof.get("reasons", []))
    return bool(
        proof.get("passed") is True
        and "llm_has_no_authorization_role" in reasons
    )


def _policy_bundle_from_sections(sections: dict[str, dict[str, Any]], dist: Path) -> bool:
    policies = sections.get("policies", {})
    return bool(
        policies.get("passed") is True
        and (dist / "policies" / "nova_auth.rego").is_file()
        and (dist / "policies" / "nova_auth_test.rego").is_file()
    )


def _release_audit_honest(manifest: dict[str, Any]) -> bool:
    if not manifest:
        return False
    return bool(
        manifest.get("mvp_status") == "accepted"
        and manifest.get("production_ready") is False
        and manifest.get("production_status") == "blocked"
        and manifest.get("release_production_status") == "blocked"
        and manifest.get("enterprise_production_ready") is False
        and manifest.get("enterprise_production_status") == "blocked"
        and manifest.get("desktop_smb_ready") is False
    )


def _runtime_dependency_profile(dist: Path) -> dict[str, Any]:
    blockers: list[str] = []
    warnings: list[str] = []
    evidence: list[str] = []
    manifest = _read_json(dist / "manifest.json")
    first_run = dist / "FIRST_RUN.md"
    artifact_type = "unknown"
    if manifest.get("artifact_type") == "nova_auth_desktop_distribution":
        artifact_type = "portable_source_distribution"
    else:
        blockers.append("desktop_runtime_artifact_type_unknown")
    text = first_run.read_text(encoding="utf-8", errors="ignore") if first_run.is_file() else ""
    if not first_run.is_file():
        blockers.append("desktop_first_run_doc_missing")
    elif "Python" not in text and "python" not in text:
        blockers.append("desktop_host_python_dependency_not_documented")
    else:
        warnings.append("desktop_requires_host_python_documented")
        evidence.append(str(first_run))
    return {
        "passed": not blockers,
        "blockers": blockers,
        "warnings": warnings,
        "evidence": evidence,
        "artifact_type": artifact_type,
    }


def _no_external_api_required(dist: Path, sections: dict[str, dict[str, Any]]) -> bool:
    manifest = _read_json(dist / "manifest.json")
    embedded = _mapping(manifest.get("embedded_slm"))
    package = _mapping(sections.get("desktop_package", {}).get("payload"))
    packaging_manifest = _mapping(package.get("desktop_packaging_manifest"))
    packaged_slm = _mapping(packaging_manifest.get("embedded_slm"))
    return bool(
        embedded.get("external_network_required") is False
        and embedded.get("runtime_download_allowed") is False
        and packaged_slm.get("external_network_required") is False
        and packaged_slm.get("runtime_download_allowed") is False
    )


def _verify_domain_boundary() -> dict[str, Any]:
    blockers: list[str] = []
    evidence: list[str] = []
    ledger = InMemoryLedger()
    service = ActionRegistryService(registry=InMemoryActionRegistry(), ledger=ledger)
    service.load_default_taxonomy()
    actor = Actor(type=ActorType.USER, id="desktop_gate", roles=["analyst"])
    for index, action_type in enumerate(OUT_OF_MVP_ACTION_TYPES):
        action = ActionManifest(
            schema_version="1.0",
            action_id=f"act_gate_out_of_mvp_{index}",
            action_type=action_type,
            domain="internal_bi_reporting_ops_sales",
            requested_by=actor,
            autonomy=AutonomyLevel.FULLY_AUTOMATED,
            execution_mode=ExecutionEnvironment.PROD,
            scope=ActionScope(
                segments=["all"],
                regions=["global"],
                channels=["internal"],
                horizon_days=30,
                population_pct=50,
            ),
            parameters={"budget": 1000, "discount_pct": 0.08},
            warrant_refs=[],
            reversibility=Reversibility.REVERSIBLE_WITH_COST,
            idempotency_key=f"idem_gate_out_of_mvp_{index}",
            created_at=datetime(2026, 6, 10, tzinfo=UTC),
        )
        result = service.classify_action(
            ActionClassificationRequest(schema_version="1.0", action=action),
            classified_at=datetime(2026, 6, 10, tzinfo=UTC),
        )
        blocked_by_domain = (
            "outside_mvp_action_type_default_deny" in result.reasons
            and "deny_outside_mvp_action" in result.policy_actions
            and "do_not_execute" in result.obligations
        )
        blocked_by_unknown_high = (
            "unknown_action_type_default_high" in result.reasons
            and result.required_tier == EvidenceTier.L4
        )
        if not (blocked_by_domain or blocked_by_unknown_high):
            blockers.append(f"desktop_domain_boundary_action_not_blocked:{action_type}")
        evidence.append(f"domain_boundary:{action_type}:{result.action_class}:{result.required_tier}")

    try:
        ActionTypeRegistration(
            schema_version="1.0",
            action_type="create_unpep_mutation",
            domain="internal_bi_reporting_ops_sales",
            executor="mock_executor",
            owner="platform_owner",
            blast_dimensions={name: BlastLevel.LOW for name in (
                "money",
                "reversibility",
                "automation",
                "population",
                "regulation",
                "privileges",
                "externality",
                "frequency",
            )},
            required_tier_default=EvidenceTier.L2,
            allowed_modes=[EnforcementMode.OBSERVE],
            caps=WarrantCaps(max_budget=1000, max_population_pct=1),
            reversibility_plan="Reverse in mock queue.",
            emergency_override_policy="No emergency override.",
            requires_pep=False,
        )
    except ValueError:
        evidence.append("domain_boundary:mutating_without_pep_rejected")
    else:
        blockers.append("desktop_domain_boundary_mutating_without_pep_accepted")

    return {"passed": not blockers, "blockers": blockers, "evidence": evidence}


def _scan_readiness_truth_claims(dist: Path, evidence: Path | None) -> dict[str, Any]:
    blockers: list[str] = []
    refs: list[str] = []
    roots = [dist]
    if evidence is not None:
        roots.append(evidence)
    for root in roots:
        if not root.exists():
            continue
        for path in sorted(item for item in root.rglob("*") if item.is_file()):
            if path.suffix.lower() not in {".json", ".txt", ".md", ".cmd"}:
                continue
            relative = path.relative_to(root).as_posix()
            if path.suffix.lower() == ".json":
                payload = _read_json(path)
                for key, value_path in _json_true_readiness_paths(payload):
                    blockers.append(f"desktop_release_forbidden_readiness_claim:{relative}:{key}:{value_path}")
            else:
                text = path.read_text(encoding="utf-8", errors="ignore")
                if READINESS_TRUE_RE.search(text):
                    blockers.append(f"desktop_release_forbidden_readiness_text:{relative}")
            refs.append(str(path))
    return {"blockers": blockers, "evidence": refs[:20]}


def _json_true_readiness_paths(value: Any, prefix: str = "$") -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            item_path = f"{prefix}.{key}"
            if key in READINESS_KEYS and (
                item is True
                or (
                    isinstance(item, str)
                    and item.strip().lower() in TRUE_READINESS_VALUES
                )
            ):
                findings.append((key, item_path))
            if (
                key in READY_STATUS_KEYS
                and isinstance(item, str)
                and item.strip().lower() in READY_STATUS_VALUES
            ):
                findings.append((key, item_path))
            findings.extend(_json_true_readiness_paths(item, item_path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            findings.extend(_json_true_readiness_paths(item, f"{prefix}[{index}]"))
    return findings


def _section_passed(sections: dict[str, dict[str, Any]], name: str) -> bool:
    return sections.get(name, {}).get("passed") is True


def _section_payload_value(
    sections: dict[str, dict[str, Any]],
    name: str,
    path: tuple[str, ...],
) -> Any:
    value: Any = _mapping(sections.get(name, {}).get("payload"))
    for key in path:
        value = _mapping(value).get(key)
    return value


def _load_sections(evidence_dir: Path) -> dict[str, dict[str, Any]]:
    sections: dict[str, dict[str, Any]] = {}
    if not evidence_dir.is_dir():
        return sections
    for item in evidence_dir.iterdir():
        if not item.is_dir():
            continue
        proof = _read_json(item / "proof.json")
        if proof:
            sections[item.name] = proof
    return sections


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _read_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(str(item) for item in items if str(item)))


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("desktop release gate timestamp must be timezone-aware")
    return value.astimezone(UTC)
