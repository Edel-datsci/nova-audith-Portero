package nova.authz

import rego.v1

base_input := {
	"action": {
		"id": "act_policy_001",
		"type": "generate_metric_alert",
		"class": "A1",
		"registered": true,
		"scope": {"segments": ["S2"], "regions": ["north"], "channels": ["internal_dashboard"], "horizon_days": 7, "population_pct": 1},
		"parameters": {"budget": 1000},
	},
	"warrant": {
		"present": true,
		"tier": "L1",
		"signature_valid": true,
		"revoked": false,
		"expired": false,
		"issuer_authorized": true,
		"synthetic_evidence": true,
		"allowed_action_classes": ["A1", "A2"],
		"scope": {"segments": ["S2"], "regions": ["north"], "channels": ["internal_dashboard"], "horizon_days": 14, "valid_action_types": ["generate_metric_alert"]},
		"caps": {"max_population_pct": 20, "max_budget": 1000},
	},
	"context": {"environment": "sandbox", "mode": "deny"},
}

patch(value, ops) := json.patch(value, ops)

test_a1_l1_allow if {
	result := decision with input as base_input
	result.decision == "ALLOW"
	"tier_sufficient" in result.reasons
}

test_no_warrant_denies if {
	bad := patch(base_input, [{"op": "replace", "path": "/warrant", "value": {"present": false}}])
	result := decision with input as bad
	result.decision == "DENY"
	"no_warrant" in result.reasons
	"do_not_execute" in result.obligations
}

test_cap_plus_one_denies if {
	bad := patch(base_input, [{"op": "replace", "path": "/action/parameters/budget", "value": 1001}])
	result := decision with input as bad
	result.decision == "DENY"
	"action_parameters_exceed_caps" in result.reasons
	"do_not_execute" in result.obligations
}

test_cap_exact_budget_allows if {
	good := patch(base_input, [{"op": "replace", "path": "/action/parameters/budget", "value": 1000}])
	result := decision with input as good
	result.decision == "ALLOW"
}

test_write_without_pep_denies if {
	bad := patch(base_input, [
		{"op": "add", "path": "/action/classification_reasons", "value": ["write_without_pep_default_deny"]},
		{"op": "add", "path": "/action/policy_actions", "value": ["deny_until_pep_configured"]},
	])
	result := decision with input as bad
	result.decision == "DENY"
	"write_without_pep_default_deny" in result.reasons
	"do_not_execute" in result.obligations
}

test_outside_mvp_action_denies if {
	bad := patch(base_input, [
		{"op": "add", "path": "/action/classification_reasons", "value": ["outside_mvp_action_type_default_deny"]},
		{"op": "add", "path": "/action/policy_actions", "value": ["deny_outside_mvp_action"]},
	])
	result := decision with input as bad
	result.decision == "DENY"
	"outside_mvp_action_type_default_deny" in result.reasons
	"do_not_execute" in result.obligations
}

test_invalid_signature_denies if {
	bad := patch(base_input, [{"op": "replace", "path": "/warrant/signature_valid", "value": false}])
	result := decision with input as bad
	result.decision == "DENY"
	"invalid_signature" in result.reasons
}

test_expired_warrant_denies if {
	bad := patch(base_input, [{"op": "replace", "path": "/warrant/expired", "value": true}])
	result := decision with input as bad
	result.decision == "DENY"
	"expired_warrant" in result.reasons
}

test_revoked_warrant_denies if {
	bad := patch(base_input, [{"op": "replace", "path": "/warrant/revoked", "value": true}])
	result := decision with input as bad
	result.decision == "DENY"
	"revoked_warrant" in result.reasons
}

test_unregistered_action_denies if {
	bad := patch(base_input, [{"op": "replace", "path": "/action/registered", "value": false}])
	result := decision with input as bad
	result.decision == "DENY"
	"unknown_action_type" in result.reasons
}

test_unknown_action_class_denies if {
	bad := patch(base_input, [{"op": "replace", "path": "/action/class", "value": "Z9"}])
	result := decision with input as bad
	result.decision == "DENY"
	"unknown_action_class" in result.reasons
	"fail_closed" in result.obligations
}

test_scope_mismatch_denies if {
	bad := patch(base_input, [{"op": "replace", "path": "/action/scope/regions", "value": ["east"]}])
	result := decision with input as bad
	result.decision == "DENY"
	"action_scope_not_subset_of_warrant_scope" in result.reasons
}

test_synthetic_evidence_in_prod_denies if {
	bad := patch(base_input, [{"op": "replace", "path": "/context/environment", "value": "prod"}])
	result := decision with input as bad
	result.decision == "DENY"
	"synthetic_evidence_not_allowed_in_prod" in result.reasons
}

test_a4_l1_probes_not_executes if {
	bad := patch(base_input, [
		{"op": "replace", "path": "/action/class", "value": "A4"},
		{"op": "replace", "path": "/warrant/allowed_action_classes", "value": ["A4"]},
	])
	result := decision with input as bad
	result.decision == "PROBE"
	"a4_requires_l3_minimum" in result.reasons
	"do_not_execute" in result.obligations
}

test_a5_l1_denies if {
	bad := patch(base_input, [
		{"op": "replace", "path": "/action/class", "value": "A5"},
		{"op": "replace", "path": "/warrant/allowed_action_classes", "value": ["A5"]},
	])
	result := decision with input as bad
	result.decision == "DENY"
	"warrant_tier_lower_than_required" in result.reasons
	"required_L4" in result.reasons
	"actual_L1" in result.reasons
}

test_a3_l1_degrades_to_recommendation if {
	bad := patch(base_input, [
		{"op": "replace", "path": "/action/class", "value": "A3"},
		{"op": "replace", "path": "/warrant/allowed_action_classes", "value": ["A3"]},
	])
	result := decision with input as bad
	result.decision == "DEGRADE"
	"degrade_a3_to_recommendation" in result.reasons
	result.degraded_action_type == "recommend_ops_investigation"
	"do_not_execute_original" in result.obligations
}

test_a2_l1_requires_human_approval if {
	bad := patch(base_input, [{"op": "replace", "path": "/action/class", "value": "A2"}])
	result := decision with input as bad
	result.decision == "HUMAN_APPROVAL"
	"a2_l1_requires_human_approval" in result.reasons
}

test_a5_l4_requires_independent_human_approval if {
	good := patch(base_input, [
		{"op": "replace", "path": "/action/class", "value": "A5"},
		{"op": "replace", "path": "/warrant/tier", "value": "L4"},
		{"op": "replace", "path": "/warrant/allowed_action_classes", "value": ["A5"]},
	])
	result := decision with input as good
	result.decision == "HUMAN_APPROVAL"
	"a5_requires_independent_human_approval" in result.reasons
}

test_a0_read_only_without_warrant_allows if {
	read_only := patch(base_input, [
		{"op": "replace", "path": "/action/class", "value": "A0"},
		{"op": "replace", "path": "/warrant", "value": {"present": false}},
	])
	result := decision with input as read_only
	result.decision == "ALLOW"
	"a0_read_only_no_warrant_allowed" in result.reasons
}

test_action_type_outside_warrant_scope_denies if {
	bad := patch(base_input, [{"op": "replace", "path": "/action/type", "value": "another_action"}])
	result := decision with input as bad
	result.decision == "DENY"
	"action_type_not_in_warrant_scope" in result.reasons
}

test_cap_splitting_aggregate_denies if {
	bad := patch(base_input, [{"op": "add", "path": "/action/classification_reasons", "value": ["aggregate_budget_exceeds_registered_cap"]}])
	result := decision with input as bad
	result.decision == "DENY"
	"cap_splitting_detected" in result.reasons
	"do_not_execute" in result.obligations
}
