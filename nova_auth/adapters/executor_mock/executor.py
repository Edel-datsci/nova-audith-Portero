from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import uuid4

from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.ports import LedgerPort
from nova_auth.domain.enums import AuditEventType, DecisionType, ExecutionStatus
from nova_auth.domain.models import (
    ActionManifest,
    Actor,
    AuditEvent,
    AuthorizationDecision,
    DecisionLease,
    ExecutionResult,
    canonical_json,
)
from nova_auth.interfaces.sdk.pep import DecisionLeaseSigner, validate_decision_lease


class MockExecutorError(RuntimeError):
    """A caller tried to bypass or corrupt the enforced execution path."""


@dataclass
class MockExecutor:
    """Mock executor that refuses direct or unverifiable execution.

    It models the production rule: executors accept only PEP-issued signed decision leases.
    The executor does not call PDP itself; it verifies the runtime envelope and idempotency.
    """

    signer: DecisionLeaseSigner = field(default_factory=DecisionLeaseSigner)
    ledger: LedgerPort | None = None
    _executions_by_idempotency: dict[str, ExecutionResult] = field(default_factory=dict)
    _executed_actions: list[ActionManifest] = field(default_factory=list)

    def execute(
        self,
        action: ActionManifest,
        *,
        decision: AuthorizationDecision | None = None,
        lease: DecisionLease | None = None,
        now: datetime | None = None,
        expected_degraded: bool = False,
    ) -> ExecutionResult:
        evaluated_at = _utc(now)
        if decision is None or lease is None:
            return self._blocked(
                action,
                decision=decision,
                lease=lease,
                reasons=["direct_executor_call_without_decision_lease", "executor_rejected_bypass"],
                executed_at=evaluated_at,
            )
        if action.idempotency_key in self._executions_by_idempotency:
            previous = self._executions_by_idempotency[action.idempotency_key]
            return previous.model_copy(
                update={
                    "execution_id": f"exe_{uuid4().hex}",
                    "status": ExecutionStatus.DUPLICATE,
                    "reasons": [*previous.reasons, "duplicate_idempotency_key_no_duplicate_execution"],
                    "executed_at": evaluated_at,
                    "output": {**previous.output, "duplicate_of": previous.execution_id},
                }
            )

        expected_decision = DecisionType.DEGRADE if expected_degraded else DecisionType.ALLOW
        validation_errors = validate_decision_lease(
            action=action,
            decision=decision,
            lease=lease,
            signer=self.signer,
            now=evaluated_at,
            expected_decision=expected_decision,
        )
        if validation_errors:
            return self._blocked(
                action,
                decision=decision,
                lease=lease,
                reasons=[*validation_errors, "executor_verified_decision_token_and_blocked"],
                executed_at=evaluated_at,
            )

        status = ExecutionStatus.DEGRADED_EXECUTED if expected_degraded else ExecutionStatus.EXECUTED
        result = ExecutionResult(
            schema_version="1.0",
            execution_id=f"exe_{uuid4().hex}",
            action_id=action.action_id,
            idempotency_key=action.idempotency_key,
            status=status,
            decision_id=decision.decision_id,
            lease_id=lease.lease_id,
            reasons=["mock_executor_accepted_signed_decision_lease", "idempotent_execution_recorded"],
            obligations=decision.obligations,
            executed_action=action,
            output={"executed": True, "executor": "mock_executor", "degraded": expected_degraded},
            executed_at=evaluated_at,
        )
        self._executions_by_idempotency[action.idempotency_key] = result
        self._executed_actions.append(action)
        return result

    def executed_count(self) -> int:
        return len(self._executed_actions)

    def executions(self) -> list[ActionManifest]:
        return list(self._executed_actions)

    def _blocked(
        self,
        action: ActionManifest,
        *,
        decision: AuthorizationDecision | None,
        lease: DecisionLease | None,
        reasons: list[str],
        executed_at: datetime,
    ) -> ExecutionResult:
        result = ExecutionResult(
            schema_version="1.0",
            execution_id=f"exe_{uuid4().hex}",
            action_id=action.action_id,
            idempotency_key=action.idempotency_key,
            status=ExecutionStatus.BLOCKED,
            decision_id=decision.decision_id if decision else None,
            lease_id=lease.lease_id if lease else None,
            reasons=list(dict.fromkeys(reasons)),
            obligations=decision.obligations if decision else ["do_not_execute"],
            executed_action=None,
            output={"executed": False},
            executed_at=executed_at,
        )
        # 38E: bypass attempts hit the executor directly (no PEP, so no PEP-side logging);
        # the executor itself records the denied attempt when a ledger is bound.
        if self.ledger is not None:
            self.ledger.append(
                AuditEvent(
                    schema_version="1.0",
                    event_id=f"evt_{uuid4().hex}",
                    event_type=AuditEventType.EXECUTION_BLOCKED,
                    aggregate_id=result.execution_id,
                    occurred_at=executed_at,
                    actor=Actor(type="service", id="mock_executor", roles=["executor"]),
                    payload_hash=sha256_text(canonical_json(result)),
                    metadata={
                        "action_id": action.action_id,
                        "bypass_attempt": "true",
                        "reasons": ",".join(result.reasons[:5]),
                    },
                )
            )
        return result


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("executor timestamp must be timezone-aware")
    return value.astimezone(UTC)
