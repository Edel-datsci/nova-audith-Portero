from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CLASSIFICATION_PEP_PDP_PROTECTED = "pep_pdp_protected"
CLASSIFICATION_EXPLICITLY_EXEMPT = "explicitly_exempt_non_action_mutation"
CLASSIFICATION_BLOCKED = "blocked"
MUTATING_METHODS = ("POST", "PUT", "PATCH", "DELETE")


@dataclass(frozen=True)
class MutatingRouteClassification:
    classification: str
    reason: str
    ledger_behavior: str
    covering_test: str


# Every mutating HTTP route must be explicitly classified. The desktop
# anti-bypass gate fails closed when a mutating route exists without an entry here, or when
# an entry goes stale. Only `pep_pdp_protected` routes may reach an executor; exempt routes
# mutate governance/registry state and must never execute business actions.
MUTATING_ROUTE_CLASSIFICATIONS: dict[tuple[str, str], MutatingRouteClassification] = {
    ("POST", "/panel/session"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason=(
            "Panel bootstrap-token exchange (40A): grants a read-only browser session via "
            "single-use token; never touches authorization or execution state."
        ),
        ledger_behavior="none_local_session_only",
        covering_test="tests/integration/test_panel_http.py;tests/adversarial/test_panel_security_adversarial.py",
    ),
    ("POST", "/panel/api/audit-export"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason=(
            "Writes the 38G local audit-export ZIP artifact; changes no authorization "
            "state and requires a valid panel session plus Origin/Host checks."
        ),
        ledger_behavior="reads_ledger_writes_local_artifact",
        covering_test="tests/integration/test_panel_http.py",
    ),
    ("POST", "/panel/api/modes/{domain}"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason=(
            "Panel mode switch (40B): delegates to DomainModeService.set_mode with the "
            "same admin-role and approval validation as /modes; session+Origin gated; "
            "governance state only, never executes actions."
        ),
        ledger_behavior="mode_changed",
        covering_test="tests/integration/test_panel_http.py;tests/adversarial/test_panel_security_adversarial.py",
    ),
    ("POST", "/panel/api/warrants/{warrant_id}/revoke"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason=(
            "Panel kill-switch (40B): delegates to WarrantIssuerService.revoke (same as "
            "/warrants/{id}/revoke); revocation only removes authority, never grants it."
        ),
        ledger_behavior="warrant_revoked",
        covering_test="tests/integration/test_panel_http.py",
    ),
    ("POST", "/panel/api/onboarding"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason=(
            "First-run wizard (40B): records language/mode choice; the mode change goes "
            "through DomainModeService.set_mode with full validation and ledger event."
        ),
        ledger_behavior="mode_changed+local_onboarding_marker",
        covering_test="tests/integration/test_panel_http.py",
    ),
    ("POST", "/panel/api/keystore/backup"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason=(
            "Panel-triggered 38D encrypted keystore backup: writes a password-protected "
            "local artifact; touches no authorization state."
        ),
        ledger_behavior="writes_local_encrypted_artifact",
        covering_test="tests/integration/test_panel_http.py",
    ),
    ("POST", "/panel/api/value-report"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason=(
            "Persists the weekly value summary as a local report artifact; read-only "
            "projection of the ledger plus a file write."
        ),
        ledger_behavior="reads_ledger_writes_local_artifact",
        covering_test="tests/integration/test_panel_http.py",
    ),
    ("POST", "/execute/mock"): MutatingRouteClassification(
        classification=CLASSIFICATION_PEP_PDP_PROTECTED,
        reason=(
            "Single execution endpoint; PEP SDK authorizes via PDP and the executor only "
            "accepts PEP-signed decision leases."
        ),
        ledger_behavior="execution_attempted+authorization_decision+execution_result",
        covering_test="tests/integration/test_execute_mock_http.py;tests/adversarial/test_local_anti_bypass.py",
    ),
    ("POST", "/agent-tools/call"): MutatingRouteClassification(
        classification=CLASSIFICATION_PEP_PDP_PROTECTED,
        reason=(
            "Agent tool gateway builds the ActionManifest and routes every mutating tool "
            "through PEP/PDP; agents cannot self-authorize."
        ),
        ledger_behavior="agent_tool_call+authorization_decision+execution_result",
        covering_test="tests/integration/test_agent_tools_http.py;tests/adversarial/test_local_anti_bypass.py",
    ),
    ("POST", "/authorize"): MutatingRouteClassification(
        classification=CLASSIFICATION_PEP_PDP_PROTECTED,
        reason="PDP decision endpoint itself; evaluates policy deterministically, never executes.",
        ledger_behavior="authorization_decision",
        covering_test="tests/integration/test_authorization_http.py",
    ),
    ("POST", "/actions/classify"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Deterministic blast/tier classification; computes governance metadata only.",
        ledger_behavior="action_classified",
        covering_test="tests/unit/test_action_registry_service.py",
    ),
    ("POST", "/actions/register_type"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason=(
            "Action registry mutation; domain model rejects mutating action types without "
            "requires_pep=true, so registration cannot create a PEP-free execution path."
        ),
        ledger_behavior="action_type_registered",
        covering_test="tests/unit/test_action_registry_service.py",
    ),
    ("POST", "/ai/extract"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="AI extraction is proposal-only; output carries no authority and cannot execute.",
        ledger_behavior="ai_extraction_recorded",
        covering_test="tests/unit/test_ai_proposal_boundary.py",
    ),
    ("POST", "/evidence/claims"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Evidence registry ingestion (information plane); evidence alone never executes.",
        ledger_behavior="evidence.claim.created",
        covering_test="tests/integration/test_evidence_registry_http.py",
    ),
    ("POST", "/evidence/claims/{claim_id}/classify"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Tier classification of an existing claim; conservative rule-based, no execution.",
        ledger_behavior="evidence.claim.classified",
        covering_test="tests/integration/test_tier_classifier_http.py",
    ),
    ("POST", "/evidence/claims/{claim_id}/certify"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="L3/L4 certification workflow state; issuance still requires warrant issuer path.",
        ledger_behavior="certification_recorded",
        covering_test="tests/integration/test_certifications_http.py",
    ),
    ("POST", "/evidence/claims/{claim_id}/trust/assess"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Definitional/operational trust assessment; affects tier eligibility only.",
        ledger_behavior="trust_assessment_recorded",
        covering_test="tests/integration/test_trust_http.py",
    ),
    ("POST", "/warrants/issue"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason=(
            "Warrant issuance governed by issuer allowlist, reviewer rules and signing; "
            "agents cannot issue their own warrants."
        ),
        ledger_behavior="warrant.issued",
        covering_test="tests/integration/test_warrant_http.py",
    ),
    ("POST", "/warrants/{warrant_id}/verify"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Signature verification only; no state mutation beyond ledger trace.",
        ledger_behavior="warrant.verified",
        covering_test="tests/integration/test_warrant_http.py",
    ),
    ("POST", "/warrants/{warrant_id}/revoke"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Revocation reduces authority; fail-safe direction, ledger recorded.",
        ledger_behavior="warrant.revoked",
        covering_test="tests/integration/test_warrant_http.py",
    ),
    ("POST", "/warrants/{warrant_id}/drift/assess"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Drift assessment can only flag/narrow warrants, never raise authority.",
        ledger_behavior="warrant_drift_assessed",
        covering_test="tests/integration/test_trust_http.py",
    ),
    ("POST", "/ledger/corrections"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Append-only compensating event; updates are never destructive.",
        ledger_behavior="ledger_correction_appended",
        covering_test="tests/integration/test_ledger_http.py",
    ),
    ("POST", "/ledger/manual-overrides"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Break-glass override with mandatory reason/expiry/dual-approval rules.",
        ledger_behavior="manual_override_recorded",
        covering_test="tests/integration/test_ledger_http.py",
    ),
    ("POST", "/ledger/replay/authorization/{decision_id}"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Replays a past decision for audit reproduction; no new authority.",
        ledger_behavior="authorization_replayed",
        covering_test="tests/integration/test_ledger_http.py",
    ),
    ("POST", "/modes/domains/{domain}"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Domain enforcement-mode change; versioned, approval ticket required, ledgered.",
        ledger_behavior="mode_changed",
        covering_test="tests/integration/test_modes_http.py",
    ),
    ("POST", "/pilot/e2e/run"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Synthetic pilot run; internally exercises the PEP/PDP path end to end.",
        ledger_behavior="pilot_events_recorded",
        covering_test="tests/integration/test_pilot_e2e.py",
    ),
    ("POST", "/probes/recommend"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Probe plan recommendation; unblocks denials with experiments, never executes.",
        ledger_behavior="probe_recommended",
        covering_test="tests/integration/test_probes_http.py",
    ),
    ("POST", "/production-controls/service-identity/verify"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Service identity verification helper; validates signatures, mutates nothing.",
        ledger_behavior="none_read_only_verification",
        covering_test="tests/integration/test_production_controls_http.py",
    ),
    ("POST", "/release-candidate/audit"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Release audit computation; emits honest readiness report, no execution.",
        ledger_behavior="release_audit_recorded",
        covering_test="tests/integration/test_release_candidate_http.py",
    ),
    ("POST", "/hardening/keys/rotate"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Signing key rotation; reduces risk, old keys become verify-only.",
        ledger_behavior="key_rotated",
        covering_test="tests/integration/test_hardening_http.py",
    ),
    ("POST", "/hardening/backup"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Governance state backup snapshot; operational control.",
        ledger_behavior="backup_created",
        covering_test="tests/integration/test_hardening_http.py",
    ),
    ("POST", "/hardening/backup/restore"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Backup restore with integrity verification; operational control.",
        ledger_behavior="backup_restored",
        covering_test="tests/integration/test_hardening_http.py",
    ),
    ("POST", "/hardening/chaos/run"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Chaos scenario exercising fail-closed behavior; no business mutation.",
        ledger_behavior="chaos_scenario_recorded",
        covering_test="tests/integration/test_hardening_http.py",
    ),
    ("POST", "/hardening/performance/benchmark"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="PDP latency benchmark over synthetic decisions.",
        ledger_behavior="benchmark_recorded",
        covering_test="tests/integration/test_hardening_http.py",
    ),
    ("POST", "/hardening/policy-reviews"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Policy review workflow record; governance metadata only.",
        ledger_behavior="policy_review_recorded",
        covering_test="tests/integration/test_hardening_http.py",
    ),
    ("POST", "/hardening/security/assess"): MutatingRouteClassification(
        classification=CLASSIFICATION_EXPLICITLY_EXEMPT,
        reason="Security self-assessment over adversarial scenarios; report only.",
        ledger_behavior="security_assessment_recorded",
        covering_test="tests/integration/test_hardening_http.py",
    ),
}


def build_mutating_route_inventory(app: Any) -> list[dict[str, Any]]:
    """Build the mutating-route inventory from the actual FastAPI route table."""

    inventory: list[dict[str, Any]] = []
    for route in app.routes:
        methods = getattr(route, "methods", None) or set()
        path = getattr(route, "path", "")
        endpoint = getattr(route, "endpoint", None)
        module = getattr(endpoint, "__module__", "") if endpoint is not None else ""
        for method in sorted(methods & set(MUTATING_METHODS)):
            entry = MUTATING_ROUTE_CLASSIFICATIONS.get((method, path))
            inventory.append(
                {
                    "method": method,
                    "path": path,
                    "module": module,
                    "classified": entry is not None,
                    "classification": entry.classification if entry else "UNCLASSIFIED",
                    "reason": entry.reason if entry else "mutating_route_without_classification",
                    "ledger_behavior": entry.ledger_behavior if entry else "unknown",
                    "covering_test": entry.covering_test if entry else "",
                }
            )
    return sorted(inventory, key=lambda item: (item["path"], item["method"]))


def verify_mutating_route_inventory(app: Any) -> dict[str, Any]:
    """Fail closed on unclassified mutating routes and on stale classification entries."""

    inventory = build_mutating_route_inventory(app)
    unclassified = [
        f"{item['method']} {item['path']}" for item in inventory if not item["classified"]
    ]
    present = {(item["method"], item["path"]) for item in inventory}
    stale = [
        f"{method} {path}"
        for (method, path) in MUTATING_ROUTE_CLASSIFICATIONS
        if (method, path) not in present
    ]
    return {
        "passed": not unclassified and not stale,
        "mutating_route_count": len(inventory),
        "pep_pdp_protected_count": sum(
            1
            for item in inventory
            if item["classification"] == CLASSIFICATION_PEP_PDP_PROTECTED
        ),
        "explicitly_exempt_count": sum(
            1
            for item in inventory
            if item["classification"] == CLASSIFICATION_EXPLICITLY_EXEMPT
        ),
        "unclassified_routes": sorted(unclassified),
        "stale_classifications": sorted(stale),
        "inventory": inventory,
        "production_ready": False,
    }
