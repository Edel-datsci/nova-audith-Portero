package nova.authz

import rego.v1

# Deterministic single else-chain mirroring the in-process adapter
# (nova_auth/adapters/policy_opa/client.py::_evaluate_policy) check order exactly.
# Exactly one branch can produce the decision, so OPA can never raise a
# complete-rule conflict and the desktop golden-corpus equivalence proof stays valid.

default decision := {
	"decision": "DENY",
	"reasons": ["default_deny"],
	"obligations": ["log_authorization_decision", "fail_closed", "do_not_execute"],
	"degraded_action_type": null,
}

tier_rank := {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}

required_tier := {"A0": "L0", "A1": "L1", "A2": "L1", "A3": "L2", "A4": "L3", "A5": "L4"}

decision := deny_multi(["unknown_action_class"], ["fail_closed"]) if {
	not required_tier[action_class]
} else := deny_multi(["unknown_action_type"], ["register_action_type"]) if {
	not action_registered
} else := a0_allow_result if {
	action_class == "A0"
	not warrant_present
} else := deny_multi(["no_warrant"], ["create_probe_plan"]) if {
	not warrant_present
} else := deny_multi(["invalid_signature"], ["log_attempt"]) if {
	object.get(input, ["warrant", "signature_valid"], false) != true
} else := deny_multi(["revoked_warrant"], ["log_attempt"]) if {
	object.get(input, ["warrant", "revoked"], false) == true
} else := deny_multi(["expired_warrant"], ["create_probe_plan"]) if {
	object.get(input, ["warrant", "expired"], false) == true
} else := deny_multi(["issuer_not_authorized_for_tier"], ["log_attempt"]) if {
	object.get(input, ["warrant", "issuer_authorized"], false) != true
} else := deny_multi(["synthetic_evidence_not_allowed_in_prod"], ["use_sandbox_or_real_evidence"]) if {
	object.get(input, ["warrant", "synthetic_evidence"], false) == true
	environment == "prod"
} else := deny_multi(["action_type_not_in_warrant_scope"], ["create_probe_plan"]) if {
	not action_type in object.get(input, ["warrant", "scope", "valid_action_types"], [])
} else := deny_multi(["action_class_not_allowed_by_warrant"], ["request_warrant_reissue"]) if {
	not action_class in object.get(input, ["warrant", "allowed_action_classes"], [])
} else := deny_multi(["action_scope_not_subset_of_warrant_scope"], ["create_target_scope_probe"]) if {
	not scope_contained
} else := deny_multi(["action_parameters_exceed_caps"], ["reduce_scope_or_budget"]) if {
	not caps_respected
} else := deny_multi(["aggregate_budget_exceeds_registered_cap", "cap_splitting_detected"], ["reduce_scope_or_budget"]) if {
	"aggregate_budget_exceeds_registered_cap" in classification_reasons
} else := deny_multi(["aggregate_budget_exceeds_high_threshold", "cap_splitting_detected"], ["reduce_scope_or_budget"]) if {
	"aggregate_budget_exceeds_high_threshold" in classification_reasons
} else := deny_multi(["write_without_pep_default_deny"], ["register_pep_before_execution"]) if {
	write_without_pep
} else := deny_multi(["outside_mvp_action_type_default_deny"], ["register_explicit_domain_policy_before_execution"]) if {
	outside_mvp
} else := probe_result if {
	tier_insufficient
	action_class == "A4"
	warrant_tier in {"L1", "L2"}
} else := degrade_result if {
	tier_insufficient
	action_class == "A3"
	warrant_tier == "L1"
} else := tier_deny_result if {
	tier_insufficient
} else := human_a2_result if {
	action_class == "A2"
	warrant_tier == "L1"
} else := human_a5_result if {
	action_class == "A5"
} else := allow_result

action_class := object.get(input, ["action", "class"], "UNKNOWN")

action_type := object.get(input, ["action", "type"], "")

action_registered if object.get(input, ["action", "registered"], false) == true

warrant_present if object.get(input, ["warrant", "present"], false) == true

warrant_tier := object.get(input, ["warrant", "tier"], "L0")

environment := object.get(input, ["context", "environment"], "prod")

classification_reasons := object.get(input, ["action", "classification_reasons"], [])

policy_actions := object.get(input, ["action", "policy_actions"], [])

write_without_pep if "write_without_pep_default_deny" in classification_reasons

write_without_pep if "deny_until_pep_configured" in policy_actions

outside_mvp if "outside_mvp_action_type_default_deny" in classification_reasons

outside_mvp if "deny_outside_mvp_action" in policy_actions

# Mirrors TIER_RANK.get(tier, -1) < TIER_RANK[required]; only evaluated after
# the unknown_action_class branch, so required_tier[action_class] is defined.
tier_insufficient if {
	object.get(tier_rank, warrant_tier, -1) < tier_rank[required_tier[action_class]]
}

tier_shortfall_reasons := array.concat(
	["policy_as_code_rego_v0", "warrant_tier_lower_than_required"],
	[
		sprintf("required_%s", [required_tier[action_class]]),
		sprintf("actual_%s", [warrant_tier]),
	],
)

pass_reasons := [
	"policy_as_code_rego_v0",
	"signature_valid",
	"warrant_not_expired",
	"scope_contained",
	"caps_respected",
	"tier_sufficient",
]

a0_allow_result := {
	"decision": "ALLOW",
	"reasons": ["policy_as_code_rego_v0", "a0_read_only_no_warrant_allowed", "tier_sufficient"],
	"obligations": ["log_authorization_decision", "log_execution"],
	"degraded_action_type": null,
}

probe_result := {
	"decision": "PROBE",
	"reasons": array.concat(tier_shortfall_reasons, ["a4_requires_l3_minimum", "probe_required_to_raise_tier"]),
	"obligations": ["log_authorization_decision", "create_probe_plan", "do_not_execute"],
	"degraded_action_type": null,
}

degrade_result := {
	"decision": "DEGRADE",
	"reasons": array.concat(tier_shortfall_reasons, ["degrade_a3_to_recommendation"]),
	"obligations": ["log_authorization_decision", "execute_degraded_recommend_only", "do_not_execute_original"],
	"degraded_action_type": "recommend_ops_investigation",
}

tier_deny_result := {
	"decision": "DENY",
	"reasons": tier_shortfall_reasons,
	"obligations": ["log_authorization_decision", "create_probe_plan", "do_not_execute"],
	"degraded_action_type": null,
}

human_a2_result := {
	"decision": "HUMAN_APPROVAL",
	"reasons": array.concat(pass_reasons, ["a2_l1_requires_human_approval"]),
	"obligations": ["log_authorization_decision", "require_human_approval", "log_execution"],
	"degraded_action_type": null,
}

human_a5_result := {
	"decision": "HUMAN_APPROVAL",
	"reasons": array.concat(pass_reasons, ["a5_requires_independent_human_approval"]),
	"obligations": ["log_authorization_decision", "require_independent_review", "log_execution"],
	"degraded_action_type": null,
}

allow_result := {
	"decision": "ALLOW",
	"reasons": pass_reasons,
	"obligations": ["log_authorization_decision", "log_execution"],
	"degraded_action_type": null,
}

deny_multi(extra_reasons, extra_obligations) := {
	"decision": "DENY",
	"reasons": array.concat(["policy_as_code_rego_v0"], extra_reasons),
	"obligations": array.concat(["log_authorization_decision"], array.concat(extra_obligations, ["do_not_execute"])),
	"degraded_action_type": null,
}

scope_contained if {
	every segment in object.get(input, ["action", "scope", "segments"], []) {
		segment in object.get(input, ["warrant", "scope", "segments"], [])
	}
	every region in object.get(input, ["action", "scope", "regions"], []) {
		region in object.get(input, ["warrant", "scope", "regions"], [])
	}
	every channel in object.get(input, ["action", "scope", "channels"], []) {
		channel in object.get(input, ["warrant", "scope", "channels"], [])
	}
	object.get(input, ["action", "scope", "horizon_days"], 0) <= object.get(input, ["warrant", "scope", "horizon_days"], 0)
}

caps_respected if {
	population_respected
	budget_respected
	discount_respected
}

population_respected if {
	object.get(input, ["warrant", "caps", "max_population_pct"], null) == null
}

population_respected if {
	cap := object.get(input, ["warrant", "caps", "max_population_pct"], null)
	cap != null
	object.get(input, ["action", "scope", "population_pct"], 0) <= cap
}

budget_respected if {
	object.get(input, ["warrant", "caps", "max_budget"], null) == null
}

budget_respected if {
	object.get(input, ["action", "parameters", "budget"], null) == null
}

budget_respected if {
	cap := object.get(input, ["warrant", "caps", "max_budget"], null)
	cap != null
	budget := object.get(input, ["action", "parameters", "budget"], null)
	budget != null
	budget <= cap
}

discount_respected if {
	object.get(input, ["warrant", "caps", "max_discount_pct"], null) == null
}

discount_respected if {
	object.get(input, ["action", "parameters", "discount_pct"], null) == null
}

discount_respected if {
	cap := object.get(input, ["warrant", "caps", "max_discount_pct"], null)
	cap != null
	discount := object.get(input, ["action", "parameters", "discount_pct"], null)
	discount != null
	discount <= cap
}
