from __future__ import annotations

from enum import StrEnum


SCHEMA_VERSION = "1.0"


class ProducerType(StrEnum):
    DASHBOARD = "dashboard"
    MODEL = "model"
    AGENT = "agent"
    EXPERIMENT = "experiment"
    ANALYSIS = "analysis"


class EvidenceType(StrEnum):
    DESCRIPTIVE = "descriptive"
    CORRELATIONAL = "correlational"
    DID = "did"
    IV = "iv"
    SYNTHETIC_CONTROL = "synthetic_control"
    RCT = "rct"
    SWITCHBACK = "switchback"
    EXPERT_REVIEW = "expert_review"
    SIMULATION = "simulation"


class EvidenceTier(StrEnum):
    L0 = "L0"
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"
    L4 = "L4"


class EvidenceClaimStatus(StrEnum):
    RECEIVED = "received"
    QUARANTINED = "quarantined"
    CLASSIFIED = "classified"
    REVIEW_REQUIRED = "review_required"
    REJECTED = "rejected"


class ActionClass(StrEnum):
    A0 = "A0"
    A1 = "A1"
    A2 = "A2"
    A3 = "A3"
    A4 = "A4"
    A5 = "A5"


class BlastLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ActorType(StrEnum):
    AGENT = "agent"
    USER = "user"
    SERVICE = "service"


class AutonomyLevel(StrEnum):
    HUMAN_DECIDES = "human_decides"
    HUMAN_APPROVES = "human_approves"
    FULLY_AUTOMATED = "fully_automated"


class ExecutionEnvironment(StrEnum):
    SANDBOX = "sandbox"
    STAGING = "staging"
    PROD = "prod"


class Reversibility(StrEnum):
    ROLLBACK_IMMEDIATE = "rollback_immediate"
    REVERSIBLE_WITH_COST = "reversible_with_cost"
    IRREVERSIBLE = "irreversible"
    UNKNOWN = "unknown"


class DecisionType(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    DEGRADE = "DEGRADE"
    PROBE = "PROBE"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"


class ExecutionStatus(StrEnum):
    EXECUTED = "executed"
    BLOCKED = "blocked"
    DUPLICATE = "duplicate"
    DEGRADED_EXECUTED = "degraded_executed"
    PROBE_CREATED = "probe_created"
    HUMAN_APPROVAL_REQUIRED = "human_approval_required"
    DRY_RUN = "dry_run"


class EnforcementMode(StrEnum):
    OBSERVE = "observe"
    WARN = "warn"
    DENY = "deny"


class EffectDirection(StrEnum):
    INCREASE = "increase"
    DECREASE = "decrease"
    NO_CHANGE = "no_change"
    UNKNOWN = "unknown"


class AuditEventType(StrEnum):
    EVIDENCE_CLAIM_CREATED = "evidence.claim.created"
    EVIDENCE_CLAIM_REJECTED = "evidence.claim.rejected"
    EVIDENCE_CLAIM_QUARANTINED = "evidence.claim.quarantined"
    EVIDENCE_CLAIM_CLASSIFIED = "evidence.claim.classified"
    EVIDENCE_CLAIM_CLASSIFICATION_REJECTED = "evidence.claim.classification_rejected"
    WARRANT_ISSUED = "warrant.issued"
    WARRANT_REVOKED = "warrant.revoked"
    AUTHORIZATION_DECIDED = "authorization.decided"
    EXECUTION_ATTEMPTED = "execution.attempted"
    EXECUTION_BLOCKED = "execution.blocked"
    EXECUTION_COMPLETED = "execution.completed"
    PROBE_RECOMMENDED = "probe.recommended"
    POLICY_VERSION_CHANGED = "policy.version.changed"
    ENFORCEMENT_MODE_CHANGED = "enforcement.mode.changed"
    ENFORCEMENT_MODE_ALERT = "enforcement.mode.alert"
    WOULD_DENY_RECORDED = "authorization.would_deny"
    ACTION_TYPE_REGISTERED = "action.type.registered"
    ACTION_CLASSIFIED = "action.classified"
    LEDGER_CORRECTION_APPLIED = "ledger.correction.applied"
    MANUAL_OVERRIDE_REJECTED = "manual_override.rejected"
    MANUAL_OVERRIDE_ACCEPTED = "manual_override.accepted"
    LEDGER_EXPORT_CREATED = "ledger.export.created"
    AGENT_TOOL_CALLED = "agent.tool.called"
    AGENT_TOOL_BLOCKED = "agent.tool.blocked"
    AGENT_TOOL_COMPLETED = "agent.tool.completed"
    EVIDENCE_TRUST_ASSESSED = "evidence.trust.assessed"
    WARRANT_DRIFT_ASSESSED = "warrant.drift.assessed"
    CERTIFICATION_ASSESSED = "certification.assessed"
    KEY_ROTATED = "key.rotated"
    BACKUP_CREATED = "backup.created"
    BACKUP_RESTORED = "backup.restored"
    CHAOS_SCENARIO_RUN = "chaos.scenario.run"
    SECURITY_ASSESSMENT_RUN = "security.assessment.run"
    PERFORMANCE_BENCHMARK_RUN = "performance.benchmark.run"
    POLICY_REVIEW_RECORDED = "policy.review.recorded"
    PRODUCTION_READINESS_REVIEWED = "production.readiness.reviewed"
    RELEASE_CANDIDATE_AUDITED = "release.candidate.audited"


class ProbeType(StrEnum):
    AB_TEST = "ab_test"
    CLUSTER_RCT = "cluster_rct"
    SWITCHBACK = "switchback"
    GEO_EXPERIMENT = "geo_experiment"
    HOLDOUT = "holdout"
    SYNTHETIC_CONTROL = "synthetic_control"
    DID_PRETRENDS = "did_with_pretrends"
    SHADOW_MODE = "shadow_mode"
    EXPERT_REVIEW = "expert_review"
    BLOCK = "block"
