from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Callable, Protocol
from uuid import uuid4

from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.ports import LedgerPort
from nova_auth.adapters.executors.connector_secrets import (
    ConnectorSecretError,
    ConnectorSecretStore,
)
from nova_auth.adapters.security.egress_allowlist import EgressAllowlist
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

WEBHOOK_SIGNATURE_HEADER = "X-NOVA-Signature"
WEBHOOK_TIMESTAMP_HEADER = "X-NOVA-Timestamp"
WEBHOOK_ACTION_HEADER = "X-NOVA-Action-Id"
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_CIRCUIT_THRESHOLD = 5


@dataclass(frozen=True)
class WebhookResponse:
    status_code: int
    ok: bool
    error: str = ""


class WebhookTransport(Protocol):
    def post(
        self,
        *,
        url: str,
        headers: dict[str, str],
        body: bytes,
        timeout_seconds: float,
    ) -> WebhookResponse: ...


@dataclass
class HttpxWebhookTransport:
    """Real transport. Imported lazily so the offline core never requires httpx."""

    def post(
        self,
        *,
        url: str,
        headers: dict[str, str],
        body: bytes,
        timeout_seconds: float,
    ) -> WebhookResponse:
        import httpx

        try:
            response = httpx.post(url, content=body, headers=headers, timeout=timeout_seconds)
        except httpx.TimeoutException as exc:
            return WebhookResponse(status_code=0, ok=False, error=f"timeout:{exc}")
        except httpx.HTTPError as exc:
            return WebhookResponse(status_code=0, ok=False, error=f"transport_error:{exc}")
        return WebhookResponse(
            status_code=response.status_code,
            ok=200 <= response.status_code < 300,
            error="" if 200 <= response.status_code < 300 else f"http_{response.status_code}",
        )


@dataclass
class SignedWebhookExecutor:
    """Production-shaped connector executor for outbound signed webhooks (41A).

    It enforces the same rule the mock executor proves: it acts only on a PEP-issued,
    signed decision lease for an ALLOW/DEGRADE decision. Beyond that it adds the real
    connector controls:
      - egress allowlist (deny-by-default) before any network touch;
      - HMAC-SHA256 body signature using a DPAPI-protected per-connector secret;
      - idempotency cache (no duplicate side effects on replay);
      - bounded retries, only for idempotent transient failures;
      - per-connector circuit breaker that fails closed when a target keeps failing.
    The transport is injected, so the whole path is deterministic and offline-testable.
    """

    egress_allowlist: EgressAllowlist
    secret_store: ConnectorSecretStore
    transport: WebhookTransport
    signer: DecisionLeaseSigner = field(default_factory=DecisionLeaseSigner)
    ledger: LedgerPort | None = None
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_retries: int = DEFAULT_MAX_RETRIES
    circuit_threshold: int = DEFAULT_CIRCUIT_THRESHOLD
    sleep: Callable[[float], None] = lambda _seconds: None
    _executions_by_idempotency: dict[str, ExecutionResult] = field(default_factory=dict)
    _consecutive_failures: dict[str, int] = field(default_factory=dict)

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
                reasons=[
                    "direct_executor_call_without_decision_lease",
                    "webhook_executor_rejected_bypass",
                ],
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
                reasons=[*validation_errors, "webhook_executor_verified_decision_token_and_blocked"],
                executed_at=evaluated_at,
            )

        connector_id = str(action.parameters.get("connector_id", "")).strip()
        url = str(action.parameters.get("webhook_url", "")).strip()
        if not connector_id or not url:
            return self._blocked(
                action,
                decision=decision,
                lease=lease,
                reasons=["webhook_connector_id_or_url_missing", "fail_closed"],
                executed_at=evaluated_at,
            )

        egress = self.egress_allowlist.check(url)
        if not egress.allowed:
            return self._blocked(
                action,
                decision=decision,
                lease=lease,
                reasons=[egress.reason, "egress_denied_by_allowlist"],
                executed_at=evaluated_at,
            )

        if self._consecutive_failures.get(connector_id, 0) >= self.circuit_threshold:
            return self._blocked(
                action,
                decision=decision,
                lease=lease,
                reasons=["connector_circuit_open_fail_closed", connector_id],
                executed_at=evaluated_at,
            )

        try:
            secret = self.secret_store.get_secret(connector_id)
        except ConnectorSecretError as exc:
            return self._blocked(
                action,
                decision=decision,
                lease=lease,
                reasons=[str(exc), "connector_secret_unavailable"],
                executed_at=evaluated_at,
            )

        body, headers = self._signed_request(action, secret, evaluated_at)
        last_error = ""
        attempts = 0
        for attempt in range(self.max_retries + 1):
            attempts = attempt + 1
            response = self.transport.post(
                url=url, headers=headers, body=body, timeout_seconds=self.timeout_seconds
            )
            if response.ok:
                self._consecutive_failures[connector_id] = 0
                return self._executed(
                    action,
                    decision=decision,
                    lease=lease,
                    connector_id=connector_id,
                    status_code=response.status_code,
                    attempts=attempts,
                    degraded=expected_degraded,
                    executed_at=evaluated_at,
                )
            last_error = response.error or f"http_{response.status_code}"
            if not _is_transient(response):
                break
            if attempt < self.max_retries:
                self.sleep(0.0)

        self._consecutive_failures[connector_id] = self._consecutive_failures.get(connector_id, 0) + 1
        return self._blocked(
            action,
            decision=decision,
            lease=lease,
            reasons=["webhook_delivery_failed", last_error, f"attempts_{attempts}"],
            executed_at=evaluated_at,
        )

    # -- helpers ------------------------------------------------------------------

    def _signed_request(
        self, action: ActionManifest, secret: bytes, now: datetime
    ) -> tuple[bytes, dict[str, str]]:
        payload = {
            "action_id": action.action_id,
            "action_type": action.action_type,
            "idempotency_key": action.idempotency_key,
            "domain": action.domain,
            "timestamp": now.isoformat(),
            "payload": _safe_payload(action.parameters),
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(secret, body, hashlib.sha256).hexdigest()
        headers = {
            "Content-Type": "application/json",
            WEBHOOK_SIGNATURE_HEADER: f"v1={signature}",
            WEBHOOK_TIMESTAMP_HEADER: now.isoformat(),
            WEBHOOK_ACTION_HEADER: action.action_id,
        }
        return body, headers

    def _executed(
        self,
        action: ActionManifest,
        *,
        decision: AuthorizationDecision,
        lease: DecisionLease,
        connector_id: str,
        status_code: int,
        attempts: int,
        degraded: bool,
        executed_at: datetime,
    ) -> ExecutionResult:
        status = ExecutionStatus.DEGRADED_EXECUTED if degraded else ExecutionStatus.EXECUTED
        result = ExecutionResult(
            schema_version="1.0",
            execution_id=f"exe_{uuid4().hex}",
            action_id=action.action_id,
            idempotency_key=action.idempotency_key,
            status=status,
            decision_id=decision.decision_id,
            lease_id=lease.lease_id,
            reasons=[
                "signed_webhook_delivered",
                "idempotent_execution_recorded",
                f"connector_{connector_id}",
            ],
            obligations=decision.obligations,
            executed_action=action,
            output={
                "executed": True,
                "executor": "signed_webhook",
                "connector_id": connector_id,
                "status_code": status_code,
                "attempts": attempts,
                "degraded": degraded,
            },
            executed_at=executed_at,
        )
        self._executions_by_idempotency[action.idempotency_key] = result
        return result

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
        if self.ledger is not None:
            self.ledger.append(
                AuditEvent(
                    schema_version="1.0",
                    event_id=f"evt_{uuid4().hex}",
                    event_type=AuditEventType.EXECUTION_BLOCKED,
                    aggregate_id=result.execution_id,
                    occurred_at=executed_at,
                    actor=Actor(type="service", id="signed_webhook_executor", roles=["executor"]),
                    payload_hash=sha256_text(canonical_json(result)),
                    metadata={
                        "action_id": action.action_id,
                        "bypass_attempt": "true" if decision is None or lease is None else "false",
                        "reasons": ",".join(result.reasons[:5]),
                    },
                )
            )
        return result


def _is_transient(response: WebhookResponse) -> bool:
    if response.status_code == 0:  # timeout / connection error
        return True
    return response.status_code == 429 or 500 <= response.status_code < 600


def _safe_payload(parameters: dict[str, object]) -> dict[str, object]:
    # Never forward routing/secret-resolution fields to the remote endpoint.
    redacted = {"connector_id", "webhook_url", "secret", "api_key", "token"}
    return {
        key: value
        for key, value in parameters.items()
        if key not in redacted and isinstance(value, (str, int, float, bool))
    }


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("webhook executor timestamp must be timezone-aware")
    return value.astimezone(UTC)
