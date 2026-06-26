from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

DISTRIBUTION_SCOPE_INTERNAL = "internal_first_party"
DISTRIBUTION_SCOPE_EXTERNAL = "external_commercial"
SLM_EXTERNAL_MARKER = "external_not_bundled"
REQUIRED_SELF_CHECK_CONTROLS = (
    "local_policy_runtime",
    "desktop_sqlite",
    "secure_keystore",
    "dataset_trust",
    "audit_export",
    "local_service_identity_status",
)


def evaluate_desktop_smb_release(bundle: dict[str, Any]) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
    """Pure, deterministic Desktop/SMB release gate over a collected evidence bundle.

    The gate fails closed. It binds every proof to the exact built artifact, requires all
    local controls (38B-38H) plus the clean-room smoke (39C), keeps enterprise production
    blocked unconditionally, and marks the large LLM as an external (non-bundled) endpoint.

    Code signing: governed by `distribution_scope`. Per the first-party internal decision,
    `internal_first_party` does not block on an unsigned artifact (the unsigned status is
    still reported honestly); `external_commercial` requires an Authenticode signature.
    """

    blockers: list[str] = []
    warnings: list[str] = []
    scope = str(bundle.get("distribution_scope", DISTRIBUTION_SCOPE_INTERNAL))
    if scope not in {DISTRIBUTION_SCOPE_INTERNAL, DISTRIBUTION_SCOPE_EXTERNAL}:
        blockers.append(f"distribution_scope_invalid:{scope}")

    artifact = _mapping(bundle.get("artifact"))
    installer = _mapping(bundle.get("installer"))
    self_check = _mapping(bundle.get("self_check_proof"))
    clean_room = _mapping(bundle.get("clean_room_proof"))
    bypass = _mapping(bundle.get("bypass_probe"))
    authenticode = _mapping(bundle.get("authenticode"))

    # --- artifact existence + integrity binding -------------------------------------
    exe_sha = str(artifact.get("exe_sha256", ""))
    if artifact.get("artifact_type") != "nova_auth_desktop_standalone_executable":
        blockers.append("artifact_manifest_missing_or_invalid")
    if not exe_sha.startswith("sha256:"):
        blockers.append("artifact_exe_sha256_missing")
    if bundle.get("artifact_exe_sha256_on_disk") != exe_sha:
        blockers.append("artifact_mutated_after_manifest")
    if artifact.get("production_ready") is not False:
        blockers.append("artifact_claims_production_ready")

    installer_sha = str(installer.get("installer_sha256", ""))
    if installer.get("installer_type") != "nsis_per_user":
        blockers.append("installer_manifest_missing_or_invalid")
    if not installer_sha.startswith("sha256:"):
        blockers.append("installer_sha256_missing")
    if bundle.get("installer_sha256_on_disk") != installer_sha:
        blockers.append("installer_mutated_after_manifest")
    if installer.get("artifact_manifest_sha256") != bundle.get("artifact_manifest_sha256_on_disk"):
        blockers.append("installer_not_bound_to_current_artifact_manifest")

    # --- evidence-to-artifact temporal binding --------------------------------------
    built_at = _parse(artifact.get("built_at"))
    if built_at is None:
        blockers.append("artifact_built_at_invalid")
    for name, proof in (("self_check", self_check), ("clean_room", clean_room)):
        checked = _parse(proof.get("checked_at"))
        if checked is None:
            blockers.append(f"{name}_proof_checked_at_invalid")
        elif built_at is not None and checked < built_at:
            # A proof generated before the artifact cannot describe it.
            blockers.append(f"{name}_evidence_predates_artifact")

    if clean_room.get("installer_sha256") != installer_sha:
        blockers.append("clean_room_not_bound_to_current_installer")

    # --- local controls (38B-38H) via the self-check proof --------------------------
    if self_check.get("self_check_type") != "nova_auth_desktop_self_check":
        blockers.append("self_check_proof_missing")
    else:
        if self_check.get("passed") is not True:
            blockers.append("self_check_failed")
        control_status = {c.get("check"): bool(c.get("passed")) for c in self_check.get("checks", [])}
        for control in REQUIRED_SELF_CHECK_CONTROLS:
            if control_status.get(control) is not True:
                blockers.append(f"local_control_failed:{control}")
        if self_check.get("large_llm_endpoint") != SLM_EXTERNAL_MARKER:
            blockers.append("large_llm_not_marked_external")

    # --- clean-room smoke (39C) -----------------------------------------------------
    if clean_room.get("clean_room_verified") is not True or clean_room.get("passed") is not True:
        blockers.append("clean_room_smoke_failed")

    # --- anti-bypass (38E) ----------------------------------------------------------
    if bypass.get("passed") is not True:
        blockers.append("anti_bypass_probe_failed")

    # --- code signing (scope-governed, honest) --------------------------------------
    artifact_signed = bool(authenticode.get("signed"))
    if not artifact_signed:
        if scope == DISTRIBUTION_SCOPE_EXTERNAL:
            blockers.append("blocked_unsigned_artifact_external_commercial_scope")
        else:
            warnings.append("artifact_unsigned_accepted_for_internal_first_party_scope")

    # --- enterprise production stays blocked, always --------------------------------
    if bundle.get("enterprise_production_ready") is True:
        blockers.append("enterprise_production_ready_must_be_false")

    # --- no false readiness injected anywhere ---------------------------------------
    for source_name, source in (("artifact", artifact), ("installer", installer),
                                ("self_check", self_check), ("clean_room", clean_room)):
        if source.get("desktop_smb_ready") is True:
            blockers.append(f"{source_name}_preclaims_desktop_smb_ready")
        if source.get("enterprise_production_ready") is True:
            blockers.append(f"{source_name}_claims_enterprise_production_ready")

    passed = not blockers
    return {
        "schema_version": "1.0",
        "gate_name": "desktop_smb_release_gate",
        "generated_at": datetime.now(UTC).isoformat(),
        "distribution_scope": scope,
        "passed": passed,
        "desktop_smb_ready": passed,
        "desktop_smb_status": "passed" if passed else "blocked",
        "artifact_built": exe_sha.startswith("sha256:"),
        "installer_built": installer_sha.startswith("sha256:"),
        "artifact_signed": artifact_signed,
        "clean_room_verified": clean_room.get("clean_room_verified") is True,
        "external_customer_pc_verified": bool(clean_room.get("external_customer_pc_verified")),
        "local_controls_verified": "self_check_failed" not in blockers
        and not any(b.startswith("local_control_failed") for b in blockers),
        "anti_bypass_verified": bypass.get("passed") is True,
        "large_llm_endpoint": SLM_EXTERNAL_MARKER,
        "large_llm_operational_dependency": "private_gpu_vllm_endpoint_external",
        "production_ready": False,
        "production_status": "blocked",
        "enterprise_production_ready": False,
        "enterprise_production_status": "blocked",
        "enterprise_production_blockers": ["enterprise_infra_not_verified"],
        "only_remaining_debt": "large_gpu_llm_operational" if passed else "multiple",
        "exe_sha256": exe_sha,
        "installer_sha256": installer_sha,
        "blockers": _dedupe(blockers),
        "warnings": _dedupe(warnings),
        "reasons": [
            "desktop_smb_release_gate_passed" if passed else "desktop_smb_release_gate_blocked",
            "enterprise_production_remains_blocked",
            "large_gpu_llm_runs_on_external_private_vllm_endpoint",
        ],
    }


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _parse(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))
