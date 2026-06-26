from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from nova_auth.application.authorization_service import AuthorizationService
from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.ports import LedgerPort
from nova_auth.application.probe_service import ProbeEngineService
from nova_auth.application.warrant_service import WarrantIssuerService
from nova_auth.domain.enums import AuditEventType, DecisionType, ExecutionStatus, ProbeType, EvidenceTier
from nova_auth.domain.models import (
    ActionManifest,
    Actor,
    AuditEvent,
    AuthorizationContext,
    AuthorizationDecision,
    AuthorizationRequest,
    DecisionLease,
    ExecutionResult,
    ProbePlan,
    ProbeRecommendationRequest,
    WarrantToken,
    canonical_json,
)

LEASE_SECRET = b"nova-auth-local-decision-lease-secret-v1"


class PepExecutionError(RuntimeError):
    """PEP or executor enforcement failure."""


@dataclass
class DecisionLeaseSigner:
    """Small signed runtime envelope for the mock PEP/executor path.

    This is intentionally local and replaceable. Production should use KMS-backed JWS or
    Ed25519 envelopes with key rotation, audience binding, and mTLS between PEP/executor.
    """

    secret: bytes = LEASE_SECRET

    def sign_payload(self, payload: dict[str, object]) -> str:
        body = _b64(json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8"))
        sig = _b64(hmac.new(self.secret, body.encode("ascii"), hashlib.sha256).digest())
        return f"v1.{body}.{sig}"

    def verify_payload(self, token: str) -> dict[str, object] | None:
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "v1":
            return None
        body = parts[1]
        expected = _b64(hmac.new(self.secret, body.encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(expected, parts[2]):
            return None
        try:
            decoded = base64.urlsafe_b64decode(_pad(body)).decode("utf-8")
            value = json.loads(decoded)
        except (ValueError, UnicodeDecodeError):
            return None
        return value if isinstance(value, dict) else None

    def sign_lease(self, lease: DecisionLease) -> DecisionLease:
        unsigned = lease.model_dump(mode="json", exclude={"decision_token"}, exclude_none=True)
        token = self.sign_payload(unsigned)
        return lease.model_copy(update={"decision_token": token})

    def verify_lease(self, lease: DecisionLease) -> bool:
        payload = self.verify_payload(lease.decision_token)
        if payload is None:
            return False
        expected = lease.model_dump(mode="json", exclude={"decision_token"}, exclude_none=True)
        return payload == expected


@dataclass
class PepClient:
    """Python PEP SDK for authorization + mock execution.

    The SDK is the only supported path to the mock executor. It authorizes through the PDP,
    creates a signed short-lived lease, enforces obligations, and logs execution outcomes.
    """

    authorization_service: AuthorizationService
    warrant_service: WarrantIssuerService
    executor: object
    ledger: LedgerPort
    signer: DecisionLeaseSigner = field(default_factory=DecisionLeaseSigner)
    default_lease_seconds: int = 30
    blocked_cache: dict[str, ExecutionResult] = field(default_factory=dict)
    probe_engine: ProbeEngineService | None = None

    def execute_with_authorization(
        self,
        action: ActionManifest,
        *,
        warrant: WarrantToken | None,
        context: AuthorizationContext,
        lease_seconds: int | None = None,
        now: datetime | None = None,
        dry_run: bool = False,
    ) -> ExecutionResult:
        evaluated_at = _utc(now or context.time)
        cache_key = self._blocked_cache_key(action, warrant, context)
        if cache_key in self.blocked_cache:
            return self.blocked_cache[cache_key]

        decision, lease = self.authorize_for_execution(
            action,
            warrant=warrant,
            context=context,
            lease_seconds=lease_seconds,
            now=evaluated_at,
        )
        result = self.execute_authorized_decision(
            action,
            decision=decision,
            lease=lease,
            warrant=warrant,
            now=evaluated_at,
            dry_run=dry_run,
        )
        if result.status in {ExecutionStatus.BLOCKED.value, ExecutionStatus.PROBE_CREATED.value, ExecutionStatus.HUMAN_APPROVAL_REQUIRED.value}:
            self.blocked_cache[cache_key] = result
        return result

    def authorize_for_execution(
        self,
        action: ActionManifest,
        *,
        warrant: WarrantToken | None,
        context: AuthorizationContext,
        lease_seconds: int | None = None,
        now: datetime | None = None,
    ) -> tuple[AuthorizationDecision, DecisionLease | None]:
        evaluated_at = _utc(now or context.time)
        request = AuthorizationRequest(
            schema_version="1.0",
            request_id=f"req_exec_{uuid4().hex}",
            subject=action.requested_by,
            action=action,
            warrant=warrant,
            context=context.model_copy(update={"time": evaluated_at}),
        )
        decision = self.authorization_service.authorize(request)
        self._log_attempt(action, decision, evaluated_at)
        if str(decision.decision) not in {DecisionType.ALLOW.value, DecisionType.DEGRADE.value}:
            return decision, None
        lease_action = decision.degraded_action if str(decision.decision) == DecisionType.DEGRADE.value and decision.degraded_action else action
        lease_ttl = lease_seconds if lease_seconds is not None else self.default_lease_seconds
        issued_at = evaluated_at
        lease = DecisionLease(
            schema_version="1.0",
            lease_id=f"lse_{uuid4().hex}",
            decision_id=decision.decision_id,
            action_id=lease_action.action_id,
            decision=decision.decision,
            action_hash=sha256_text(canonical_json(lease_action)),
            warrant_id=warrant.warrant_id if warrant else None,
            policy_result_hash=decision.policy_result_hash,
            issued_at=issued_at,
            expires_at=issued_at + timedelta(seconds=lease_ttl),
            decision_token="unsigned",
        )
        return decision, self.signer.sign_lease(lease)

    def execute_authorized_decision(
        self,
        action: ActionManifest,
        *,
        decision: AuthorizationDecision,
        lease: DecisionLease | None,
        warrant: WarrantToken | None,
        now: datetime | None = None,
        dry_run: bool = False,
    ) -> ExecutionResult:
        evaluated_at = _utc(now)
        decision_value = str(decision.decision)
        if decision_value == DecisionType.DENY.value:
            return self._blocked(action, decision, None, ["authorization_denied", *decision.reasons], evaluated_at)
        if decision_value == DecisionType.PROBE.value:
            return self._probe(action, decision, evaluated_at)
        if decision_value == DecisionType.HUMAN_APPROVAL.value:
            return self._human_approval(action, decision, evaluated_at)
        if decision_value == DecisionType.DEGRADE.value:
            degraded = decision.degraded_action
            if degraded is None:
                return self._blocked(action, decision, lease, ["degrade_decision_missing_degraded_action", "fail_closed"], evaluated_at)
            if "execute_degraded_recommend_only" not in decision.obligations:
                return self._blocked(action, decision, lease, ["degrade_obligation_missing", "fail_closed"], evaluated_at)
            return self._execute(degraded, decision, lease, warrant, evaluated_at, dry_run=dry_run, degraded=True)
        if decision_value == DecisionType.ALLOW.value:
            if _allow_contains_non_execution_marker(decision):
                return self._blocked(
                    action,
                    decision,
                    lease,
                    ["allow_decision_contains_non_execution_marker", "fail_closed", *decision.reasons],
                    evaluated_at,
                )
            if "log_execution" not in decision.obligations:
                return self._blocked(action, decision, lease, ["missing_log_execution_obligation", "fail_closed"], evaluated_at)
            return self._execute(action, decision, lease, warrant, evaluated_at, dry_run=dry_run, degraded=False)
        return self._blocked(action, decision, lease, ["unknown_decision", "fail_closed"], evaluated_at)

    def _execute(
        self,
        action: ActionManifest,
        decision: AuthorizationDecision,
        lease: DecisionLease | None,
        warrant: WarrantToken | None,
        now: datetime,
        *,
        dry_run: bool,
        degraded: bool,
    ) -> ExecutionResult:
        if lease is None:
            return self._blocked(action, decision, None, ["decision_lease_missing", "fail_closed"], now)
        if warrant is not None:
            verification = self.warrant_service.verify(warrant, verified_at=now)
            if not verification.valid:
                return self._blocked(action, decision, lease, ["warrant_invalid_at_execution_time", *verification.reasons, "fail_closed"], now)
        if dry_run:
            result = _execution_result(
                action=action,
                decision=decision,
                lease=lease,
                status=ExecutionStatus.DRY_RUN,
                reasons=[*decision.reasons, "dry_run_no_mutation"],
                obligations=decision.obligations,
                executed_action=action,
                executed_at=now,
                output={"would_execute": True},
            )
            self._log_result(result, AuditEventType.EXECUTION_BLOCKED, now)
            return result
        executor = self.executor
        if not hasattr(executor, "execute"):
            raise PepExecutionError("executor_missing_execute_method")
        result = executor.execute(action, decision=decision, lease=lease, now=now, expected_degraded=degraded)  # type: ignore[attr-defined]
        result = result.model_copy(update={"reasons": _dedupe([*decision.reasons, *result.reasons])})
        self._log_result(result, AuditEventType.EXECUTION_COMPLETED if result.status in {ExecutionStatus.EXECUTED.value, ExecutionStatus.DEGRADED_EXECUTED.value, ExecutionStatus.DUPLICATE.value} else AuditEventType.EXECUTION_BLOCKED, now)
        return result

    def _blocked(
        self,
        action: ActionManifest,
        decision: AuthorizationDecision | None,
        lease: DecisionLease | None,
        reasons: list[str],
        now: datetime,
    ) -> ExecutionResult:
        result = _execution_result(
            action=action,
            decision=decision,
            lease=lease,
            status=ExecutionStatus.BLOCKED,
            reasons=_dedupe(reasons),
            obligations=decision.obligations if decision else ["do_not_execute"],
            executed_action=None,
            executed_at=now,
            output={"executed": False},
        )
        self._log_result(result, AuditEventType.EXECUTION_BLOCKED, now)
        return result

    def _probe(self, action: ActionManifest, decision: AuthorizationDecision, now: datetime) -> ExecutionResult:
        if self.probe_engine is not None:
            recommendation = self.probe_engine.recommend(
                ProbeRecommendationRequest(
                    schema_version="1.0",
                    source_decision=decision,
                    action=action,
                    current_tier=_tier_from_reason(decision.reasons, "actual_"),
                    target_tier=_tier_from_reason(decision.reasons, "required_"),
                    sample_size=_int_parameter(action, "sample_size"),
                    max_probe_budget=_float_parameter(action, "max_probe_budget"),
                    max_probe_population_pct=_float_parameter(action, "max_probe_population_pct") or 5.0,
                    legal_approval=bool(action.parameters.get("legal_approval", False)),
                    regulated=bool(action.parameters.get("regulated", False)),
                    person_impacting=bool(action.parameters.get("person_impacting", False)),
                    high_externality=bool(action.parameters.get("high_externality", False)),
                    learning_dataset_ref=_str_parameter(action, "learning_dataset_ref"),
                    evaluation_dataset_ref=_str_parameter(action, "evaluation_dataset_ref"),
                    assignment_log_available=bool(action.parameters.get("assignment_log_available", True)),
                    created_at=now,
                ),
                generated_at=now,
            )
            probe = recommendation.probe_plans[0] if recommendation.probe_plans else None
            status = ExecutionStatus.PROBE_CREATED if probe is not None else ExecutionStatus.BLOCKED
            result = _execution_result(
                action=action,
                decision=decision,
                lease=None,
                status=status,
                reasons=_dedupe(["probe_created_instead_of_execution" if probe is not None else "probe_blocked", *decision.reasons, *recommendation.reasons]),
                obligations=decision.obligations,
                executed_action=None,
                probe_plan=probe,
                executed_at=now,
                output={"executed": False, "probe_id": probe.probe_id if probe else None, "probe_status": recommendation.status},
            )
            self._log_result(result, AuditEventType.EXECUTION_BLOCKED, now)
            return result

        probe = ProbePlan(
            schema_version="1.0",
            probe_id=f"prb_{uuid4().hex}",
            source_decision_id=decision.decision_id,
            action_id=action.action_id,
            probe_type=ProbeType.CLUSTER_RCT if "a4_requires_l3_minimum" in decision.reasons else ProbeType.SHADOW_MODE,
            objective="Raise evidential tier or reduce blast-radius before execution.",
            scope=action.scope,
            duration_days=min(max(action.scope.horizon_days, 7), 30),
            max_population_pct=min(action.scope.population_pct, 5.0),
            max_budget=float(action.parameters.get("budget", 0) or 0),
            requirements=["assignment_log", "holdout", "srm_audit", "kill_switch", "independent_review_if_a4"],
            created_at=now,
        )
        result = _execution_result(
            action=action,
            decision=decision,
            lease=None,
            status=ExecutionStatus.PROBE_CREATED,
            reasons=["probe_created_instead_of_execution", *decision.reasons],
            obligations=decision.obligations,
            executed_action=None,
            probe_plan=probe,
            executed_at=now,
            output={"executed": False, "probe_id": probe.probe_id},
        )
        self._log_probe(probe, now)
        self._log_result(result, AuditEventType.EXECUTION_BLOCKED, now)
        return result

    def _human_approval(self, action: ActionManifest, decision: AuthorizationDecision, now: datetime) -> ExecutionResult:
        result = _execution_result(
            action=action,
            decision=decision,
            lease=None,
            status=ExecutionStatus.HUMAN_APPROVAL_REQUIRED,
            reasons=["human_approval_required_before_execution", *decision.reasons],
            obligations=decision.obligations,
            executed_action=None,
            executed_at=now,
            output={"executed": False},
        )
        self._log_result(result, AuditEventType.EXECUTION_BLOCKED, now)
        return result

    def _log_attempt(self, action: ActionManifest, decision: AuthorizationDecision, now: datetime) -> None:
        self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=AuditEventType.EXECUTION_ATTEMPTED,
                aggregate_id=action.action_id,
                occurred_at=now,
                actor=Actor(type="service", id="pep_sdk", roles=["pep"]),
                payload_hash=sha256_text(canonical_json(decision)),
                metadata={"decision": str(decision.decision), "idempotency_key": action.idempotency_key},
            )
        )

    def _log_result(self, result: ExecutionResult, event_type: AuditEventType, now: datetime) -> None:
        self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=event_type,
                aggregate_id=result.execution_id,
                occurred_at=now,
                actor=Actor(type="service", id="mock_pep_executor_path", roles=["pep", "executor"]),
                payload_hash=sha256_text(canonical_json(result)),
                metadata={"action_id": result.action_id, "status": str(result.status)},
            )
        )

    def _log_probe(self, probe: ProbePlan, now: datetime) -> None:
        self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=AuditEventType.PROBE_RECOMMENDED,
                aggregate_id=probe.probe_id,
                occurred_at=now,
                actor=Actor(type="service", id="pep_sdk", roles=["probe_template"]),
                payload_hash=sha256_text(canonical_json(probe)),
                metadata={"action_id": probe.action_id, "source_decision_id": probe.source_decision_id},
            )
        )

    def _blocked_cache_key(self, action: ActionManifest, warrant: WarrantToken | None, context: AuthorizationContext) -> str:
        payload = {
            "action_hash": sha256_text(canonical_json(action)),
            "warrant_hash": sha256_text(canonical_json(warrant)) if warrant else "no_warrant",
            "context": context.model_dump(mode="json", exclude_none=True),
        }
        return sha256_text(json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str))


def validate_decision_lease(
    *,
    action: ActionManifest,
    decision: AuthorizationDecision,
    lease: DecisionLease,
    signer: DecisionLeaseSigner,
    now: datetime | None = None,
    expected_decision: DecisionType | str | None = None,
) -> list[str]:
    evaluated_at = _utc(now)
    reasons: list[str] = []
    if not signer.verify_lease(lease):
        reasons.append("decision_token_invalid")
    if lease.expires_at <= evaluated_at:
        reasons.append("decision_lease_expired")
    if lease.decision_id != decision.decision_id:
        reasons.append("lease_decision_id_mismatch")
    if lease.action_id != action.action_id:
        reasons.append("lease_action_id_mismatch")
    if lease.action_hash != sha256_text(canonical_json(action)):
        reasons.append("lease_action_hash_mismatch")
    if lease.policy_result_hash != decision.policy_result_hash:
        reasons.append("lease_policy_hash_mismatch")
    if expected_decision is not None and str(lease.decision) != str(expected_decision):
        reasons.append("lease_decision_type_mismatch")
    if str(decision.decision) not in {DecisionType.ALLOW.value, DecisionType.DEGRADE.value}:
        reasons.append("non_executable_decision")
    return _dedupe(reasons)


def _execution_result(
    *,
    action: ActionManifest,
    decision: AuthorizationDecision | None,
    lease: DecisionLease | None,
    status: ExecutionStatus,
    reasons: list[str],
    obligations: list[str],
    executed_action: ActionManifest | None,
    executed_at: datetime,
    output: dict[str, object] | None = None,
    probe_plan: ProbePlan | None = None,
) -> ExecutionResult:
    return ExecutionResult(
        schema_version="1.0",
        execution_id=f"exe_{uuid4().hex}",
        action_id=action.action_id,
        idempotency_key=action.idempotency_key,
        status=status,
        decision_id=decision.decision_id if decision else None,
        lease_id=lease.lease_id if lease else None,
        reasons=_dedupe(reasons),
        obligations=_dedupe(obligations),
        executed_action=executed_action,
        probe_plan=probe_plan,
        output={k: v for k, v in (output or {}).items() if isinstance(v, (str, int, float, bool)) or v is None},
        executed_at=executed_at,
    )


def _tier_from_reason(reasons: list[str], prefix: str) -> EvidenceTier | None:
    for reason in reasons:
        if not reason.startswith(prefix):
            continue
        raw = reason[len(prefix):]
        try:
            return EvidenceTier(raw)
        except ValueError:
            continue
    return None


def _allow_contains_non_execution_marker(decision: AuthorizationDecision) -> bool:
    reason_markers = {
        "observe_mode_would_deny",
        "warn_mode_would_deny",
        "mandatory_hard_deny_not_overridden_by_mode",
        "write_without_pep_default_deny",
        "outside_mvp_action_type_default_deny",
    }
    obligation_markers = {
        "do_not_execute",
        "do_not_execute_original",
        "create_probe_plan",
        "require_human_approval",
        "require_independent_review",
    }
    reasons = {str(item) for item in decision.reasons}
    obligations = {str(item) for item in decision.obligations}
    return bool(
        reasons.intersection(reason_markers)
        or any(reason.startswith("would_have_been_") for reason in reasons)
        or obligations.intersection(obligation_markers)
    )


def _float_parameter(action: ActionManifest, key: str) -> float | None:
    raw = action.parameters.get(key)
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, int | float):
        return float(raw)
    if isinstance(raw, str):
        try:
            return float(raw)
        except ValueError:
            return None
    return None


def _int_parameter(action: ActionManifest, key: str) -> int | None:
    value = _float_parameter(action, key)
    if value is None:
        return None
    return int(value)


def _str_parameter(action: ActionManifest, key: str) -> str | None:
    raw = action.parameters.get(key)
    return raw if isinstance(raw, str) and raw else None


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _pad(value: str) -> bytes:
    return (value + "=" * (-len(value) % 4)).encode("ascii")


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("PEP timestamp must be timezone-aware")
    return value.astimezone(UTC)


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(str(value) for value in values))
