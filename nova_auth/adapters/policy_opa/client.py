from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

POLICY_BUNDLE_ID = "pol_rego_v0"
POLICY_COMMIT_SHA = "local-dev-rego-v0"
TIER_RANK = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}
REQUIRED_TIER = {"A0": "L0", "A1": "L1", "A2": "L1", "A3": "L2", "A4": "L3", "A5": "L4"}
ACTION_CLASS_RANK = {"A0": 0, "A1": 1, "A2": 2, "A3": 3, "A4": 4, "A5": 5}


class PolicyEngineUnavailable(RuntimeError):
    """The policy engine could not return a trustworthy decision."""


@dataclass(frozen=True)
class OpaPolicyEngineAdapter:
    """HTTP adapter for an OPA server.

    The domain/application layers depend only on a policy-engine port. OPA remains replaceable
    by Cedar/Oso/etc. because this adapter consumes and returns plain structured data.
    """

    opa_url: str = "http://localhost:8181"
    decision_path: str = "/v1/data/nova/authz/decision"
    timeout_seconds: float = 2.0
    policy_bundle_id: str = POLICY_BUNDLE_ID
    policy_commit_sha: str = POLICY_COMMIT_SHA

    def decide(self, policy_input: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.opa_url.rstrip('/')}{self.decision_path}"
        try:
            response = httpx.post(url, json={"input": policy_input}, timeout=self.timeout_seconds)
            response.raise_for_status()
            body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise PolicyEngineUnavailable("opa_unavailable") from exc
        result = body.get("result")
        if not isinstance(result, dict):
            raise PolicyEngineUnavailable("opa_result_missing")
        return _normalize_policy_result(result, self.policy_bundle_id, self.policy_commit_sha)


@dataclass(frozen=True)
class InProcessOpaPolicyEngineAdapter:
    """Deterministic in-process evaluator mirroring policies/nova_auth.rego for tests/dev.

    This is not a second source of authority for production. It exists so unit/integration tests
    can run in constrained environments without an OPA binary or server, while the Rego bundle
    remains the deployable policy artifact.
    """

    policy_bundle_id: str = POLICY_BUNDLE_ID
    policy_commit_sha: str = POLICY_COMMIT_SHA

    def decide(self, policy_input: dict[str, Any]) -> dict[str, Any]:
        return _normalize_policy_result(
            _evaluate_policy(policy_input, self.policy_bundle_id),
            self.policy_bundle_id,
            self.policy_commit_sha,
        )


@dataclass(frozen=True)
class UnavailablePolicyEngineAdapter:
    """Test/chaos adapter that always fails to verify fail-closed behavior."""

    policy_bundle_id: str = POLICY_BUNDLE_ID
    policy_commit_sha: str = POLICY_COMMIT_SHA

    def decide(self, policy_input: dict[str, Any]) -> dict[str, Any]:
        raise PolicyEngineUnavailable("simulated_policy_engine_unavailable")


def _evaluate_policy(input_data: dict[str, Any], policy_bundle_id: str) -> dict[str, Any]:
    reasons: list[str] = ["policy_as_code_rego_v0"]
    obligations: list[str] = ["log_authorization_decision"]

    action = input_data.get("action") or {}
    warrant = input_data.get("warrant") or {"present": False}
    context = input_data.get("context") or {}
    policy = input_data.get("policy") or {}

    action_class = str(action.get("class", "UNKNOWN"))
    action_type = str(action.get("type", ""))
    action_scope = action.get("scope") or {}
    action_params = action.get("parameters") or {}
    environment = str(context.get("environment", "prod"))

    if not policy.get("bundle_id") and not policy_bundle_id:
        return _deny([*reasons, "policy_bundle_missing"], [*obligations, "fail_closed"])
    if action_class not in REQUIRED_TIER:
        return _deny([*reasons, "unknown_action_class"], [*obligations, "fail_closed"])
    if not bool(action.get("registered", False)):
        return _deny([*reasons, "unknown_action_type"], [*obligations, "register_action_type"])
    if action_class == "A0" and not warrant.get("present", False):
        return {
            "decision": "ALLOW",
            "reasons": _dedupe([*reasons, "a0_read_only_no_warrant_allowed", "tier_sufficient"]),
            "obligations": _dedupe([*obligations, "log_execution"]),
            "degraded_action_type": None,
        }
    if not warrant.get("present", False):
        return _deny([*reasons, "no_warrant"], [*obligations, "create_probe_plan"])
    if not bool(warrant.get("signature_valid", False)):
        return _deny([*reasons, "invalid_signature"], [*obligations, "log_attempt"])
    if bool(warrant.get("revoked", False)):
        return _deny([*reasons, "revoked_warrant"], [*obligations, "log_attempt"])
    if bool(warrant.get("expired", False)):
        return _deny([*reasons, "expired_warrant"], [*obligations, "create_probe_plan"])
    if not bool(warrant.get("issuer_authorized", False)):
        return _deny([*reasons, "issuer_not_authorized_for_tier"], [*obligations, "log_attempt"])
    if bool(warrant.get("synthetic_evidence", False)) and environment == "prod":
        return _deny([*reasons, "synthetic_evidence_not_allowed_in_prod"], [*obligations, "use_sandbox_or_real_evidence"])
    if action_type not in set(warrant.get("scope", {}).get("valid_action_types", [])):
        return _deny([*reasons, "action_type_not_in_warrant_scope"], [*obligations, "create_probe_plan"])
    if action_class not in set(warrant.get("allowed_action_classes", [])):
        return _deny([*reasons, "action_class_not_allowed_by_warrant"], [*obligations, "request_warrant_reissue"])
    if not _scope_contained(action_scope, warrant.get("scope") or {}):
        return _deny([*reasons, "action_scope_not_subset_of_warrant_scope"], [*obligations, "create_target_scope_probe"])
    if not _caps_respected(action_scope, action_params, warrant.get("caps") or {}):
        return _deny([*reasons, "action_parameters_exceed_caps"], [*obligations, "reduce_scope_or_budget"])

    classification_reasons = set(action.get("classification_reasons") or [])
    policy_actions = set(action.get("policy_actions") or [])
    if "aggregate_budget_exceeds_registered_cap" in classification_reasons:
        return _deny([*reasons, "aggregate_budget_exceeds_registered_cap", "cap_splitting_detected"], [*obligations, "reduce_scope_or_budget", "do_not_execute"])
    if "aggregate_budget_exceeds_high_threshold" in classification_reasons:
        return _deny([*reasons, "aggregate_budget_exceeds_high_threshold", "cap_splitting_detected"], [*obligations, "reduce_scope_or_budget", "do_not_execute"])
    if "write_without_pep_default_deny" in classification_reasons or "deny_until_pep_configured" in policy_actions:
        return _deny([*reasons, "write_without_pep_default_deny"], [*obligations, "register_pep_before_execution"])
    if "outside_mvp_action_type_default_deny" in classification_reasons or "deny_outside_mvp_action" in policy_actions:
        return _deny([*reasons, "outside_mvp_action_type_default_deny"], [*obligations, "register_explicit_domain_policy_before_execution"])

    tier = str(warrant.get("tier", "L0"))
    required = REQUIRED_TIER[action_class]
    if TIER_RANK.get(tier, -1) < TIER_RANK[required]:
        base = [*reasons, "warrant_tier_lower_than_required", f"required_{required}", f"actual_{tier}"]
        if action_class == "A4" and tier in {"L1", "L2"}:
            return {
                "decision": "PROBE",
                "reasons": _dedupe([*base, "a4_requires_l3_minimum", "probe_required_to_raise_tier"]),
                "obligations": _dedupe([*obligations, "create_probe_plan", "do_not_execute"]),
                "degraded_action_type": None,
            }
        if action_class == "A3" and tier == "L1":
            return {
                "decision": "DEGRADE",
                "reasons": _dedupe([*base, "degrade_a3_to_recommendation"]),
                "obligations": _dedupe([*obligations, "execute_degraded_recommend_only", "do_not_execute_original"]),
                "degraded_action_type": "recommend_ops_investigation",
            }
        return _deny(base, [*obligations, "create_probe_plan"])

    pass_reasons = [
        *reasons,
        "signature_valid",
        "warrant_not_expired",
        "scope_contained",
        "caps_respected",
        "tier_sufficient",
    ]
    if action_class == "A2" and tier == "L1":
        return {
            "decision": "HUMAN_APPROVAL",
            "reasons": _dedupe([*pass_reasons, "a2_l1_requires_human_approval"]),
            "obligations": _dedupe([*obligations, "require_human_approval", "log_execution"]),
            "degraded_action_type": None,
        }
    if action_class == "A5":
        return {
            "decision": "HUMAN_APPROVAL",
            "reasons": _dedupe([*pass_reasons, "a5_requires_independent_human_approval"]),
            "obligations": _dedupe([*obligations, "require_independent_review", "log_execution"]),
            "degraded_action_type": None,
        }
    return {
        "decision": "ALLOW",
        "reasons": _dedupe(pass_reasons),
        "obligations": _dedupe([*obligations, "log_execution"]),
        "degraded_action_type": None,
    }


def _deny(reasons: list[str], obligations: list[str]) -> dict[str, Any]:
    return {
        "decision": "DENY",
        "reasons": _dedupe(reasons),
        "obligations": _dedupe([*obligations, "do_not_execute"]),
        "degraded_action_type": None,
    }


def _scope_contained(action_scope: dict[str, Any], warrant_scope: dict[str, Any]) -> bool:
    return (
        set(action_scope.get("segments") or []).issubset(set(warrant_scope.get("segments") or []))
        and set(action_scope.get("regions") or []).issubset(set(warrant_scope.get("regions") or []))
        and set(action_scope.get("channels") or []).issubset(set(warrant_scope.get("channels") or []))
        and int(action_scope.get("horizon_days") or 0) <= int(warrant_scope.get("horizon_days") or 0)
    )


def _caps_respected(action_scope: dict[str, Any], parameters: dict[str, Any], caps: dict[str, Any]) -> bool:
    max_population = caps.get("max_population_pct")
    if max_population is not None and float(action_scope.get("population_pct", 0)) > float(max_population):
        return False
    max_budget = caps.get("max_budget")
    budget = parameters.get("budget")
    if max_budget is not None and budget is not None and float(budget) > float(max_budget):
        return False
    max_discount = caps.get("max_discount_pct")
    discount = parameters.get("discount_pct")
    if max_discount is not None and discount is not None and float(discount) > float(max_discount):
        return False
    return True


def _normalize_policy_result(result: dict[str, Any], bundle_id: str, commit_sha: str) -> dict[str, Any]:
    decision = str(result.get("decision", "DENY"))
    if decision not in {"ALLOW", "DENY", "DEGRADE", "PROBE", "HUMAN_APPROVAL"}:
        decision = "DENY"
    reasons = result.get("reasons") if isinstance(result.get("reasons"), list) else ["malformed_policy_result"]
    obligations = result.get("obligations") if isinstance(result.get("obligations"), list) else ["fail_closed"]
    return {
        "decision": decision,
        "reasons": _dedupe([str(reason) for reason in reasons]),
        "obligations": _dedupe([str(obligation) for obligation in obligations]),
        "degraded_action_type": result.get("degraded_action_type"),
        "policy_bundle_id": result.get("policy_bundle_id") or bundle_id or "missing_policy_bundle",
        "policy_commit_sha": result.get("policy_commit_sha") or commit_sha,
    }


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))
