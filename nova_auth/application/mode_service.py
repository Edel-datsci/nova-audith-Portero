from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from nova_auth.application.evidence_service import sha256_text
from nova_auth.application.ports import DomainModeConfigPort, LedgerPort
from nova_auth.domain.enums import ActionClass, AuditEventType, BlastLevel, EnforcementMode
from nova_auth.domain.models import (
    Actor,
    AuditEvent,
    BlastClassificationResult,
    DomainModeChangeRequest,
    DomainModeConfig,
    DomainModeResolution,
    canonical_json,
)

ADMIN_ROLES = {"mode_admin", "governance_admin", "platform_admin"}
HIGH_BLAST_ACTION_RANK = 3


class DomainModeError(RuntimeError):
    """Invalid or unauthorized enforcement-mode configuration change."""


@dataclass
class DomainModeService:
    """Domain-level observe/warn/deny rollout control.

    This service is deliberately not driven by caller-provided AuthorizationContext.mode.
    The caller may send a requested mode for diagnostics, but the effective mode is resolved
    from versioned domain configuration. Missing/stale configuration fails closed for high-blast
    action classes.
    """

    repository: DomainModeConfigPort
    ledger: LedgerPort

    def get(self, domain: str) -> DomainModeConfig | None:
        return self.repository.get(domain)

    def list(self) -> list[DomainModeConfig]:
        return self.repository.list()

    def set_mode(
        self,
        domain: str,
        request: DomainModeChangeRequest,
        *,
        changed_at: datetime | None = None,
    ) -> DomainModeConfig:
        now = _utc(changed_at)
        roles = {str(role) for role in request.changed_by.roles}
        if not roles.intersection(ADMIN_ROLES):
            raise DomainModeError("unauthorized_mode_change_requires_mode_admin")
        if request.approval_ticket is None or not request.approval_ticket.strip():
            raise DomainModeError("mode_change_without_approval_rejected")
        previous = self.repository.get(domain)
        version = 1 if previous is None else previous.version + 1
        config = DomainModeConfig(
            schema_version="1.0",
            domain=domain,
            mode=request.mode,
            version=version,
            updated_by=request.changed_by,
            reason=request.reason,
            approval_ticket=request.approval_ticket,
            updated_at=now,
            max_cache_ttl_seconds=request.max_cache_ttl_seconds,
            hard_deny_action_classes=request.hard_deny_action_classes,
        )
        saved = self.repository.save(config)
        self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=AuditEventType.ENFORCEMENT_MODE_CHANGED,
                aggregate_id=f"mode_{domain}",
                occurred_at=now,
                actor=request.changed_by,
                payload_hash=sha256_text(canonical_json(saved)),
                metadata={
                    "domain": domain,
                    "mode": str(saved.mode),
                    "version": saved.version,
                    "approval_ticket": saved.approval_ticket,
                    "previous_version": previous.version if previous else None,
                },
            )
        )
        return saved

    def resolve(
        self,
        *,
        domain: str,
        requested_mode: EnforcementMode | str | None,
        classification: BlastClassificationResult,
        resolved_at: datetime | None = None,
    ) -> DomainModeResolution:
        now = _utc(resolved_at)
        requested = EnforcementMode(str(requested_mode)) if requested_mode is not None else None
        config = self.repository.get(domain)
        action_rank = _class_rank(classification.action_class)
        reasons: list[str] = []
        configured = config is not None
        stale = False
        config_version: int | None = None

        if config is None:
            if action_rank >= HIGH_BLAST_ACTION_RANK or classification.blast_radius == BlastLevel.HIGH:
                effective = EnforcementMode.DENY
                reasons.extend(["domain_mode_missing", "high_blast_missing_mode_default_deny"])
            else:
                effective = EnforcementMode.OBSERVE
                reasons.extend(["domain_mode_missing", "low_blast_missing_mode_default_observe"])
        else:
            config_version = config.version
            age_seconds = (now - config.updated_at).total_seconds()
            stale = age_seconds > config.max_cache_ttl_seconds
            if stale:
                reasons.append("domain_mode_config_stale_max_ttl_exceeded")
                self._log_alert(domain=domain, reason="stale_mode_cache", classification=classification, occurred_at=now)
            if str(classification.action_class) in {str(item) for item in config.hard_deny_action_classes}:
                effective = EnforcementMode.DENY
                reasons.append("hard_deny_action_class_forces_deny")
            elif stale and (action_rank >= HIGH_BLAST_ACTION_RANK or classification.blast_radius == BlastLevel.HIGH):
                effective = EnforcementMode.DENY
                reasons.append("stale_mode_cache_high_blast_default_deny")
            else:
                effective = EnforcementMode(str(config.mode))
                reasons.append(f"domain_mode_configured_{effective.value}")

        if requested is not None and requested != effective:
            reasons.append("requested_mode_mismatch_with_effective_mode")
            self._log_alert(domain=domain, reason="pep_pdp_mode_mismatch", classification=classification, occurred_at=now)

        return DomainModeResolution(
            schema_version="1.0",
            domain=domain,
            requested_mode=requested,
            effective_mode=effective,
            configured=configured,
            config_version=config_version,
            stale=stale,
            reasons=_dedupe(reasons),
            resolved_at=now,
        )

    def _log_alert(
        self,
        *,
        domain: str,
        reason: str,
        classification: BlastClassificationResult,
        occurred_at: datetime,
    ) -> None:
        payload = {
            "domain": domain,
            "reason": reason,
            "action_id": classification.action_id,
            "action_class": str(classification.action_class),
            "blast_radius": str(classification.blast_radius),
        }
        self.ledger.append(
            AuditEvent(
                schema_version="1.0",
                event_id=f"evt_{uuid4().hex}",
                event_type=AuditEventType.ENFORCEMENT_MODE_ALERT,
                aggregate_id=classification.action_id,
                occurred_at=occurred_at,
                actor=Actor(type="service", id="domain_mode_service", roles=["mode_resolver"]),
                payload_hash=sha256_text(str(sorted(payload.items()))),
                metadata=payload,
            )
        )



def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("mode timestamp must be timezone-aware")
    return value.astimezone(UTC)



def _class_rank(action_class: ActionClass | str) -> int:
    return int(str(action_class)[1])



def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))
