from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from nova_auth.adapters.policy_opa.client import InProcessOpaPolicyEngineAdapter, PolicyEngineUnavailable
from nova_auth.adapters.policy_opa.mapper import build_policy_input
from nova_auth.application.action_service import ActionRegistryService
from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.mode_service import DomainModeService
from nova_auth.application.ports import LedgerPort, PolicyEnginePort
from nova_auth.application.warrant_service import WarrantIssuerService
from nova_auth.domain.enums import (
    ActionClass,
    AuditEventType,
    AutonomyLevel,
    DecisionType,
    EnforcementMode,
    Reversibility,
)
from nova_auth.domain.models import (
    ActionClassificationRequest,
    ActionManifest,
    ActionScope,
    Actor,
    AuditEvent,
    AuthorizationDecision,
    AuthorizationRequest,
    BlastClassificationResult,
    DomainModeResolution,
    WarrantVerificationResult,
    canonical_json,
)


@dataclass
class AuthorizationService:
    action_service: ActionRegistryService
    warrant_service: WarrantIssuerService
    ledger: LedgerPort
    policy_engine: PolicyEnginePort | None = None
    mode_service: DomainModeService | None = None

    def __post_init__(self) -> None:
        if self.policy_engine is None:
            self.policy_engine = InProcessOpaPolicyEngineAdapter()

    def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision:
        evaluated_at = _utc(request.context.time)
        initial_classification = self.action_service.classify_action(
            ActionClassificationRequest(
                schema_version="1.0",
                action=request.action,
                domain_mode=request.context.mode,
            ),
            classified_at=evaluated_at,
        )
        mode_resolution = self._resolve_mode(request, initial_classification, evaluated_at)
        effective_request = request.model_copy(
            update={"context": request.context.model_copy(update={"mode": mode_resolution.effective_mode, "time": evaluated_at})}
        )
        classification = initial_classification
        if str(mode_resolution.effective_mode) != str(request.context.mode):
            classification = self.action_service.classify_action(
                ActionClassificationRequest(
                    schema_version="1.0",
                    action=effective_request.action,
                    domain_mode=mode_resolution.effective_mode,
                ),
                classified_at=evaluated_at,
            )
        verification = self._verify_warrant(effective_request, evaluated_at)
        mismatch = self._warrant_ref_mismatch(effective_request)
        assert self.policy_engine is not None
        policy_bundle_id = getattr(self.policy_engine, "policy_bundle_id", effective_request.context.policy_bundle_id or "missing_policy_bundle")

        if mismatch is not None:
            raw_result = {
                "decision": "DENY",
                "reasons": ["warrant_ref_mismatch", mismatch, "fail_closed"],
                "obligations": ["log_attempt"],
                "policy_bundle_id": policy_bundle_id,
                "policy_commit_sha": getattr(self.policy_engine, "policy_commit_sha", None),
            }
            policy_result = self._apply_enforcement_mode(
                raw_result,
                request=effective_request,
                classification=classification,
                mode_resolution=mode_resolution,
                evaluated_at=evaluated_at,
            )
            return self._build_and_log_decision(
                request=effective_request,
                policy_result=policy_result,
                evaluated_at=evaluated_at,
                policy_input={"error": "warrant_ref_mismatch", "request_id": effective_request.request_id},
                classification=classification,
                mode_resolution=mode_resolution,
            )

        policy_input = build_policy_input(
            effective_request,
            classification=classification,
            verification=verification,
            policy_bundle_id=str(policy_bundle_id),
        )
        policy_input["mode_resolution"] = mode_resolution.model_dump(mode="json", exclude_none=True)
        policy_input_hash = sha256_text(_canonical_dict(policy_input))
        try:
            raw_policy_result = self.policy_engine.decide(policy_input)
        except PolicyEngineUnavailable as exc:
            raw_policy_result = {
                "decision": "DENY",
                "reasons": [str(exc), "policy_engine_unavailable", "fail_closed"],
                "obligations": ["log_attempt", "do_not_execute"],
                "policy_bundle_id": str(policy_bundle_id),
                "policy_commit_sha": getattr(self.policy_engine, "policy_commit_sha", None),
            }
        policy_result = self._apply_enforcement_mode(
            raw_policy_result,
            request=effective_request,
            classification=classification,
            mode_resolution=mode_resolution,
            evaluated_at=evaluated_at,
        )
        decision = self._build_and_log_decision(
            request=effective_request,
            policy_result=policy_result,
            evaluated_at=evaluated_at,
            policy_input=policy_input,
            policy_input_hash=policy_input_hash,
            classification=classification,
            mode_resolution=mode_resolution,
        )
        return decision

    def _resolve_mode(
        self,
        request: AuthorizationRequest,
        classification: BlastClassificationResult,
        evaluated_at: datetime,
    ) -> DomainModeResolution:
        if self.mode_service is None:
            return DomainModeResolution(
                schema_version="1.0",
                domain=request.action.domain,
                requested_mode=request.context.mode,
                effective_mode=request.context.mode,
                configured=True,
                config_version=None,
                stale=False,
                reasons=["mode_service_not_configured_context_mode_trusted_for_tests"],
                resolved_at=evaluated_at,
            )
        return self.mode_service.resolve(
            domain=request.action.domain,
            requested_mode=request.context.mode,
            classification=classification,
            resolved_at=evaluated_at,
        )

    def _verify_warrant(
        self,
        request: AuthorizationRequest,
        evaluated_at: datetime,
    ) -> WarrantVerificationResult | None:
        if request.warrant is None:
            return None
        return self.warrant_service.verify(request.warrant, verified_at=evaluated_at)

    @staticmethod
    def _warrant_ref_mismatch(request: AuthorizationRequest) -> str | None:
        if request.warrant is None:
            return None
        if not request.action.warrant_refs:
            return "action_missing_warrant_ref"
        if request.warrant.warrant_id not in request.action.warrant_refs:
            return "action_warrant_ref_does_not_match_token"
        return None

    def _apply_enforcement_mode(
        self,
        raw_policy_result: dict[str, Any],
        *,
        request: AuthorizationRequest,
        classification: BlastClassificationResult,
        mode_resolution: DomainModeResolution,
        evaluated_at: datetime,
    ) -> dict[str, Any]:
        raw_decision = str(raw_policy_result.get("decision", "DENY"))
        effective_mode = EnforcementMode(str(mode_resolution.effective_mode))
        reasons = _dedupe([str(item) for item in raw_policy_result.get("reasons", ["policy_result_missing_reasons"])])
        obligations = _dedupe([str(item) for item in raw_policy_result.get("obligations", [])])
        result = dict(raw_policy_result)
        result["reasons"] = _dedupe([*reasons, *mode_resolution.reasons])
        result["obligations"] = obligations

        forced_mode_deny = {
            "high_blast_missing_mode_default_deny",
            "stale_mode_cache_high_blast_default_deny",
        }.intersection(set(mode_resolution.reasons))
        if forced_mode_deny:
            result["decision"] = "DENY"
            result["reasons"] = _dedupe([*result["reasons"], *sorted(forced_mode_deny), "mode_resolution_forced_deny"])
            result["obligations"] = _dedupe([*obligations, "do_not_execute", "resolve_domain_mode_config"])
            result["degraded_action_type"] = None
            return result

        mandatory_hard_deny = self._is_mandatory_hard_deny(raw_policy_result, classification)
        if mandatory_hard_deny:
            result["decision"] = (
                raw_decision
                if raw_decision in {d.value for d in DecisionType}
                and raw_decision != DecisionType.ALLOW.value
                else DecisionType.DENY.value
            )
            result["reasons"] = _dedupe(
                [
                    *result["reasons"],
                    *classification.reasons,
                    *classification.policy_actions,
                    "mandatory_hard_deny_not_overridden_by_mode",
                ]
            )
            result["obligations"] = _dedupe([*obligations, *classification.obligations, "do_not_execute"])
            obligations = result["obligations"]
            if effective_mode == EnforcementMode.DENY:
                result["reasons"] = _dedupe([*result["reasons"], "deny_mode_enforced"])
            return result
        elif effective_mode == EnforcementMode.DENY:
            result["reasons"] = _dedupe([*result["reasons"], "deny_mode_enforced"])
            if raw_decision == DecisionType.DENY.value:
                result["obligations"] = _dedupe([*obligations, "do_not_execute"])
            return result
        if raw_decision == DecisionType.ALLOW.value:
            result["reasons"] = _dedupe([*result["reasons"], f"{effective_mode.value}_mode_pass_through"])
            return result

        marker = "observe_mode_would_deny" if effective_mode == EnforcementMode.OBSERVE else "warn_mode_would_deny"
        warning = "emit_warning" if effective_mode == EnforcementMode.WARN else "log_observe_only"
        preserved_decision = raw_decision if raw_decision in {d.value for d in DecisionType} else DecisionType.DENY.value
        result["decision"] = preserved_decision
        result["reasons"] = _dedupe(
            [
                marker,
                f"would_have_been_{raw_decision.lower()}",
                "mode_policy_decision_preserved",
                *result["reasons"],
            ]
        )
        result["obligations"] = _dedupe(
            [
                *obligations,
                "log_would_deny",
                warning,
                *(_non_execution_obligations(preserved_decision)),
            ]
        )
        result["mode_original_decision"] = raw_decision
        self._log_would_deny(
            request=request,
            classification=classification,
            raw_decision=raw_decision,
            final_decision=preserved_decision,
            mode=effective_mode,
            reasons=result["reasons"],
            occurred_at=evaluated_at,
        )
        return result

    @staticmethod
    def _is_mandatory_hard_deny(raw_policy_result: dict[str, Any], classification: BlastClassificationResult) -> bool:
        reasons = {
            *{str(item) for item in raw_policy_result.get("reasons", [])},
            *{str(item) for item in classification.reasons},
            *{str(item) for item in classification.policy_actions},
            *{str(item) for item in classification.obligations},
        }
        if str(classification.action_class) == ActionClass.A5.value:
            return True
        mandatory_reasons = {
            "policy_bundle_missing",
            "unknown_action_class",
            "policy_engine_unavailable",
            "opa_unavailable",
            "no_warrant",
            "invalid_signature",
            "revoked_warrant",
            "expired_warrant",
            "issuer_not_authorized_for_tier",
            "synthetic_evidence_not_allowed_in_prod",
            "unknown_action_type",
            "action_type_not_in_warrant_scope",
            "action_class_not_allowed_by_warrant",
            "action_scope_not_subset_of_warrant_scope",
            "action_parameters_exceed_caps",
            "aggregate_budget_exceeds_registered_cap",
            "aggregate_budget_exceeds_high_threshold",
            "warrant_tier_lower_than_required",
            "write_without_pep_default_deny",
            "deny_until_pep_configured",
            "outside_mvp_action_type_default_deny",
            "warrant_ref_mismatch",
            "action_warrant_ref_does_not_match_token",
        }
        return bool(reasons.intersection(mandatory_reasons))

    def _log_would_deny(
        self,
        *,
        request: AuthorizationRequest,
        classification: BlastClassificationResult,
        raw_decision: str,
        final_decision: str,
        mode: EnforcementMode,
        reasons: list[str],
        occurred_at: datetime,
    ) -> None:
        payload = {
            "request_id": request.request_id,
            "action_id": request.action.action_id,
            "action_type": request.action.action_type,
            "action_class": str(classification.action_class),
            "mode": mode.value,
            "raw_decision": raw_decision,
            "final_decision": final_decision,
            "reasons": ",".join(reasons),
        }
        self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=AuditEventType.WOULD_DENY_RECORDED,
                aggregate_id=request.action.action_id,
                occurred_at=occurred_at,
                actor=Actor(type="service", id="authorization_service", roles=["pdp", "mode_controller"]),
                payload_hash=sha256_text(_canonical_dict(payload)),
                metadata=payload,
            )
        )

    def _build_and_log_decision(
        self,
        *,
        request: AuthorizationRequest,
        policy_result: dict[str, Any],
        evaluated_at: datetime,
        policy_input: dict[str, Any],
        policy_input_hash: str | None = None,
        classification: BlastClassificationResult | None = None,
        mode_resolution: DomainModeResolution | None = None,
    ) -> AuthorizationDecision:
        if policy_input_hash is None:
            policy_input_hash = sha256_text(_canonical_dict(policy_input))
        policy_result_hash = sha256_text(_canonical_dict(policy_result))
        decision_type = DecisionType(str(policy_result.get("decision", "DENY")))
        degraded_action = None
        degraded_action_type = policy_result.get("degraded_action_type")
        if decision_type == DecisionType.DEGRADE and isinstance(degraded_action_type, str):
            degraded_action = _degraded_action(request.action, degraded_action_type, evaluated_at)

        decision = AuthorizationDecision(
            schema_version="1.0",
            decision_id=f"dec_{uuid4().hex}",
            action_id=request.action.action_id,
            decision=decision_type,
            reasons=_dedupe([str(item) for item in policy_result.get("reasons", ["policy_result_missing_reasons"])]),
            obligations=_dedupe([str(item) for item in policy_result.get("obligations", [])]),
            degraded_action=degraded_action,
            policy_bundle_id=str(policy_result.get("policy_bundle_id") or request.context.policy_bundle_id or "missing_policy_bundle"),
            policy_commit_sha=policy_result.get("policy_commit_sha"),
            policy_input_hash=policy_input_hash,
            policy_result_hash=policy_result_hash,
            evaluated_at=evaluated_at,
        )
        action_value = _extract_action_value(request.action)
        metadata = {
            "decision_id": decision.decision_id,
            "action_id": request.action.action_id,
            "action_type": request.action.action_type,
            "domain": request.action.domain,
            "decision": str(decision.decision),
            "policy_bundle_id": decision.policy_bundle_id,
            "policy_commit_sha": decision.policy_commit_sha,
            "policy_input_hash": decision.policy_input_hash,
            "policy_result_hash": decision.policy_result_hash,
            "action_class": str(classification.action_class) if classification else "unknown",
            "required_tier": str(classification.required_tier) if classification else None,
            "blast_radius": str(classification.blast_radius) if classification else None,
            "registered_action_type": classification.registered_action_type if classification else False,
            "effective_mode": str(mode_resolution.effective_mode) if mode_resolution else str(request.context.mode),
            "mode_config_version": mode_resolution.config_version if mode_resolution else None,
            "automated": str(request.action.autonomy) == AutonomyLevel.FULLY_AUTOMATED.value,
            "autonomy": str(request.action.autonomy),
            "execution_mode": str(request.action.execution_mode),
            "warrant_id": request.warrant.warrant_id if request.warrant else None,
            "warrant_tier": str(request.warrant.tier) if request.warrant else None,
            "warrant_valid_until": request.warrant.valid_until.isoformat() if request.warrant else None,
            "warrant_revoked": bool(request.warrant.revoked) if request.warrant else None,
            "action_value": action_value,
            "value_status": "present" if action_value is not None else "missing",
            "reasons": "|".join(decision.reasons),
        }
        self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=AuditEventType.AUTHORIZATION_DECIDED,
                aggregate_id=decision.decision_id,
                occurred_at=evaluated_at,
                actor=Actor(type="service", id="authorization_service", roles=["pdp"]),
                payload_hash=sha256_text(canonical_json(decision)),
                metadata=metadata,
            )
        )
        return decision


def _degraded_action(action: ActionManifest, degraded_action_type: str, evaluated_at: datetime) -> ActionManifest:
    scope = ActionScope(
        segments=action.scope.segments,
        regions=action.scope.regions,
        channels=action.scope.channels,
        horizon_days=action.scope.horizon_days,
        population_pct=min(action.scope.population_pct, 1.0),
    )
    params: dict[str, Any] = {
        "original_action_id": action.action_id,
        "original_action_type": action.action_type,
        "recommendation_only": True,
    }
    return ActionManifest(
        schema_version="1.0",
        action_id=f"act_degraded_{uuid4().hex}",
        action_type=degraded_action_type,
        domain=action.domain,
        requested_by=action.requested_by,
        autonomy=AutonomyLevel.HUMAN_DECIDES,
        execution_mode=action.execution_mode,
        scope=scope,
        parameters=params,
        warrant_refs=action.warrant_refs,
        reversibility=Reversibility.ROLLBACK_IMMEDIATE,
        expected_effect=action.expected_effect,
        idempotency_key=f"idem_degraded_{uuid4().hex}",
        created_at=evaluated_at,
    )


def _extract_action_value(action: ActionManifest) -> float | None:
    for key in ("action_value", "budget", "amount", "cost", "spend", "value"):
        raw = action.parameters.get(key)
        if raw is None:
            continue
        if isinstance(raw, bool):
            continue
        if isinstance(raw, int | float):
            return float(raw) if raw >= 0 else None
        if isinstance(raw, str):
            try:
                value = float(raw)
            except ValueError:
                continue
            return value if value >= 0 else None
    return None


def _canonical_dict(value: dict[str, Any]) -> str:
    import json

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("authorization timestamp must be timezone-aware")
    return value.astimezone(UTC)


def _non_execution_obligations(decision: str) -> list[str]:
    if decision == DecisionType.DENY.value:
        return ["do_not_execute"]
    if decision == DecisionType.PROBE.value:
        return ["create_probe_plan", "do_not_execute"]
    if decision == DecisionType.DEGRADE.value:
        return ["do_not_execute_original"]
    if decision == DecisionType.HUMAN_APPROVAL.value:
        return ["require_human_approval"]
    return ["do_not_execute"]


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))
