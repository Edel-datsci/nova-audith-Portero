from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, TypeAlias

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from nova_auth.domain.enums import (
    SCHEMA_VERSION,
    ActionClass,
    ActorType,
    AuditEventType,
    AutonomyLevel,
    BlastLevel,
    EvidenceClaimStatus,
    DecisionType,
    EffectDirection,
    ExecutionStatus,
    EnforcementMode,
    EvidenceTier,
    EvidenceType,
    ExecutionEnvironment,
    ProbeType,
    ProducerType,
    Reversibility,
)

SchemaVersion: TypeAlias = Literal["1.0"]
JsonScalar: TypeAlias = str | int | float | bool | None
StrictId = Annotated[str, Field(min_length=5, max_length=96, pattern=r"^[a-z]{3,8}_[A-Za-z0-9_.:-]+$")]
Name = Annotated[str, Field(min_length=1, max_length=128)]
Text = Annotated[str, Field(min_length=1, max_length=4000)]
Ref = Annotated[str, Field(min_length=1, max_length=512)]
MetricName = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")]
DomainName = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")]

_ID_PREFIXES: dict[str, str] = {
    "claim_id": "clm_",
    "warrant_id": "wrn_",
    "action_id": "act_",
    "decision_id": "dec_",
    "event_id": "evt_",
    "probe_id": "prb_",
    "request_id": "req_",
    "idempotency_key": "idem_",
    "lease_id": "lse_",
    "execution_id": "exe_",
    "tool_call_id": "tcl_",
    "backup_id": "bkp_",
    "run_id": "run_",
    "review_id": "rvw_",
    "report_id": "rpt_",
    "assessment_id": "asm_",
}
_MONEY_KEYS = {"budget", "amount", "cost", "revenue", "margin", "spend", "value"}
_PERCENT_KEYS = {"discount_pct", "population_pct", "conversion_rate", "defect_rate", "retention_rate"}
_SHA256_RE = re.compile(r"^sha256:[a-fA-F0-9]{64}$")


class DomainModel(BaseModel):
    """Strict infrastructure-free domain contract base."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=False,
        populate_by_name=True,
        str_strip_whitespace=True,
        use_enum_values=True,
    )


class VersionedModel(DomainModel):
    schema_version: SchemaVersion = Field(..., description="Contract version. Must be 1.0.")

    @field_validator("schema_version")
    @classmethod
    def schema_version_is_current(cls, value: str) -> str:
        if value != SCHEMA_VERSION:
            raise ValueError(f"schema_version must be {SCHEMA_VERSION}")
        return value


class Actor(DomainModel):
    type: ActorType
    id: Name
    roles: list[Name] = Field(default_factory=list)

    @field_validator("roles")
    @classmethod
    def roles_are_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="roles", allow_empty=True)


class Producer(DomainModel):
    type: ProducerType
    name: Name
    owner: Name


class ScopeBase(DomainModel):
    segments: list[Name]
    regions: list[Name]
    channels: list[Name]
    horizon_days: int = Field(..., ge=1, le=366)

    @field_validator("segments", "regions", "channels")
    @classmethod
    def scope_lists_are_non_empty(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return _unique_non_empty(value, field_name=info.field_name or "scope")


class EvidenceScope(ScopeBase):
    pass


class WarrantScope(ScopeBase):
    valid_action_types: list[Name]

    @field_validator("valid_action_types")
    @classmethod
    def action_types_are_non_empty(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="valid_action_types")


class ActionScope(ScopeBase):
    population_pct: float = Field(..., ge=0, le=100)


class StatisticalSummary(DomainModel):
    effect_estimate: float
    lower_confidence_bound: float | None = None
    alpha: float | None = Field(default=None, gt=0, lt=1)
    n: int | None = Field(default=None, ge=1)


class DataContext(DomainModel):
    synthetic: bool = Field(default=True)
    generator: Name | None = None
    generator_version: Name | None = None
    seed: int | None = Field(default=None, ge=0)


class EvidenceClaim(VersionedModel):
    claim_id: StrictId
    producer: Producer
    claim_text: Text
    evidence_type: EvidenceType
    domain: DomainName
    metrics: list[MetricName]
    semantic_refs: list[Ref] = Field(default_factory=list)
    artifact_refs: list[Ref] = Field(default_factory=list)
    lineage_refs: list[Ref] = Field(default_factory=list)
    quality_refs: list[Ref] = Field(default_factory=list)
    scope: EvidenceScope
    statistical_summary: StatisticalSummary | None = None
    limitations: list[Text] = Field(default_factory=list)
    data_context: DataContext = Field(default_factory=DataContext)
    created_at: datetime

    @field_validator("claim_id")
    @classmethod
    def claim_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "claim_id")

    @field_validator("metrics")
    @classmethod
    def metrics_are_non_empty(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="metrics")

    @field_validator("semantic_refs", "artifact_refs", "lineage_refs", "quality_refs", "limitations")
    @classmethod
    def reference_lists_are_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return _unique_non_empty(value, field_name=info.field_name or "refs", allow_empty=True)

    @field_validator("created_at")
    @classmethod
    def created_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="created_at")


class TierClassificationRequest(DomainModel):
    requested_tier: EvidenceTier | None = None
    reviewer: Name | None = None
    target_scope: EvidenceScope | None = None


class TierClassificationResult(VersionedModel):
    claim_id: StrictId
    candidate_tier: EvidenceTier
    missing_requirements: list[Name] = Field(default_factory=list)
    required_review: list[Name] = Field(default_factory=list)
    scope_constraints: list[Name] = Field(default_factory=list)
    effective_scope: EvidenceScope
    confidence_notes: list[Name] = Field(default_factory=list)
    deterministic: Literal[True] = True
    classified_at: datetime

    @field_validator("claim_id")
    @classmethod
    def claim_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "claim_id")

    @field_validator("missing_requirements", "required_review", "scope_constraints", "confidence_notes")
    @classmethod
    def classification_lists_are_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return _unique_non_empty(value, field_name=info.field_name or "classification_list", allow_empty=True)

    @field_validator("classified_at")
    @classmethod
    def classified_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="classified_at")


class SemanticMetricDefinition(VersionedModel):
    metric_ref: Ref
    metric_name: MetricName
    version: Name
    owner: Name
    dimensions: list[Name] = Field(default_factory=list)
    manifest_hash: Ref
    updated_at: datetime

    @field_validator("dimensions")
    @classmethod
    def semantic_dimensions_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="semantic_dimensions", allow_empty=True)

    @field_validator("manifest_hash")
    @classmethod
    def semantic_manifest_hash_is_sha256(cls, value: str) -> str:
        if not _SHA256_RE.match(value):
            raise ValueError("manifest_hash must use sha256:<64 hex chars>")
        return value

    @field_validator("updated_at")
    @classmethod
    def semantic_updated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="updated_at")


class QualityValidationReport(VersionedModel):
    quality_ref: Ref
    artifact_ref: Ref | None = None
    status: Literal["passed", "failed", "stale"]
    report_hash: Ref
    generated_at: datetime
    valid_until: datetime | None = None
    signature_valid: bool = True
    expectation_suite: Name | None = None
    metric_refs: list[Ref] = Field(default_factory=list)

    @field_validator("report_hash")
    @classmethod
    def quality_report_hash_is_sha256(cls, value: str) -> str:
        if not _SHA256_RE.match(value):
            raise ValueError("report_hash must use sha256:<64 hex chars>")
        return value

    @field_validator("metric_refs")
    @classmethod
    def quality_metric_refs_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="quality_metric_refs", allow_empty=True)

    @field_validator("generated_at", "valid_until")
    @classmethod
    def quality_times_are_tz_aware(cls, value: datetime | None, info: ValidationInfo) -> datetime | None:
        if value is None:
            return None
        return _require_tz_aware(value, field_name=info.field_name or "datetime")


class LineageGraph(VersionedModel):
    lineage_ref: Ref
    artifact_refs: list[Ref]
    upstream_refs: list[Ref]
    job_name: Name
    run_id: Name
    event_hash: Ref
    complete: bool
    emitted_at: datetime

    @field_validator("artifact_refs", "upstream_refs")
    @classmethod
    def lineage_refs_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return _unique_non_empty(value, field_name=info.field_name or "lineage_refs")

    @field_validator("event_hash")
    @classmethod
    def lineage_event_hash_is_sha256(cls, value: str) -> str:
        if not _SHA256_RE.match(value):
            raise ValueError("event_hash must use sha256:<64 hex chars>")
        return value

    @field_validator("emitted_at")
    @classmethod
    def lineage_emitted_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="emitted_at")


class EvidenceTrustAssessment(VersionedModel):
    claim_id: StrictId
    semantic_refs_valid: bool
    quality_refs_valid: bool
    lineage_refs_valid: bool
    semantic_manifest_hashes: dict[Ref, Ref] = Field(default_factory=dict)
    quality_report_hashes: dict[Ref, Ref] = Field(default_factory=dict)
    lineage_event_hashes: dict[Ref, Ref] = Field(default_factory=dict)
    tier_ceiling: EvidenceTier | None = None
    reasons: list[Name]
    deterministic: Literal[True] = True
    assessed_at: datetime

    @field_validator("claim_id")
    @classmethod
    def trust_claim_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "claim_id")

    @field_validator("semantic_manifest_hashes", "quality_report_hashes", "lineage_event_hashes")
    @classmethod
    def trust_hashes_are_sha256(cls, value: dict[str, str], info: ValidationInfo) -> dict[str, str]:
        for key, item in value.items():
            if not key.strip():
                raise ValueError(f"{info.field_name or 'hash_map'} contains empty key")
            if not _SHA256_RE.match(item):
                raise ValueError(f"{info.field_name or 'hash_map'} values must use sha256:<64 hex chars>")
        return dict(sorted(value.items()))

    @field_validator("reasons")
    @classmethod
    def trust_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="trust_reasons")

    @field_validator("assessed_at")
    @classmethod
    def trust_assessed_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="assessed_at")


class WarrantDriftAssessment(VersionedModel):
    warrant_id: StrictId
    claim_id: StrictId
    review_required: bool
    semantic_drift_refs: list[Ref] = Field(default_factory=list)
    quality_drift_refs: list[Ref] = Field(default_factory=list)
    lineage_drift_refs: list[Ref] = Field(default_factory=list)
    reasons: list[Name]
    assessed_at: datetime

    @field_validator("warrant_id")
    @classmethod
    def drift_warrant_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "warrant_id")

    @field_validator("claim_id")
    @classmethod
    def drift_claim_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "claim_id")

    @field_validator("semantic_drift_refs", "quality_drift_refs", "lineage_drift_refs", "reasons")
    @classmethod
    def drift_lists_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        allow_empty = (info.field_name or "") != "reasons"
        return _unique_non_empty(value, field_name=info.field_name or "drift_list", allow_empty=allow_empty)

    @field_validator("assessed_at")
    @classmethod
    def drift_assessed_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="assessed_at")


class CertificationChecklistItem(DomainModel):
    name: Name
    passed: bool
    reason: Name


class ExperimentCertificationRequest(VersionedModel):
    """Deterministic certification request for L3/L4 warrants.

    This is not an ML classifier. It checks experimental evidence, scope,
    instrumentation, multiplicity, independence and review controls before a
    high-authority warrant may be issued.
    """

    claim_id: StrictId
    requested_tier: EvidenceTier = EvidenceTier.L3
    reviewer: Name
    independent_reviewer: Name | None = None
    target_scope: EvidenceScope | None = None
    business_lcb_threshold: float = 0.0
    srm_passed: bool
    assignment_log_ref: Ref | None = None
    exposure_log_ref: Ref | None = None
    exposure_matches_assignment: bool = True
    compliance_iv_path_documented: bool = False
    multiplicity_control: bool
    number_of_segments_tested: int = Field(default=1, ge=1, le=10000)
    instrumentation_audited: bool
    pre_registration_ref: Ref | None = None
    analysis_plan_ref: Ref | None = None
    training_or_discovery_dataset_ref: Ref | None = None
    evaluation_dataset_ref: Ref | None = None
    segment_discovery_on_evaluation_data: bool = False
    interference_risk_high: bool = False
    interference_modeled: bool = False
    max_certified_population_pct: float | None = Field(default=None, ge=0, le=100)
    legal_compliance_review: bool = False
    model_risk_review: bool = False
    audit_documentation: bool = False
    seldonian_safety_check_passed: bool | None = None
    created_at: datetime

    @field_validator("claim_id")
    @classmethod
    def cert_claim_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "claim_id")

    @field_validator("created_at")
    @classmethod
    def cert_created_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="created_at")

    @model_validator(mode="after")
    def requested_tier_is_certifiable(self) -> ExperimentCertificationRequest:
        tier = EvidenceTier(str(self.requested_tier))
        if tier not in {EvidenceTier.L3, EvidenceTier.L4}:
            raise ValueError("certification module only certifies L3/L4")
        if tier == EvidenceTier.L4 and self.independent_reviewer is None:
            raise ValueError("L4 certification requires independent_reviewer")
        return self


class ExperimentCertificationResult(VersionedModel):
    claim_id: StrictId
    requested_tier: EvidenceTier
    candidate_tier: EvidenceTier
    certified: bool
    status: Literal["certified", "rejected", "scope_narrowed", "review_required"]
    effective_scope: EvidenceScope
    scope_narrowed: bool = False
    missing_requirements: list[Name] = Field(default_factory=list)
    reasons: list[Name]
    checklist: list[CertificationChecklistItem]
    lower_confidence_bound: float | None = None
    business_lcb_threshold: float = 0.0
    srm_passed: bool
    multiplicity_controlled: bool
    instrumentation_audited: bool
    independent_review_passed: bool
    legal_compliance_passed: bool
    model_risk_review_passed: bool
    audit_documentation_present: bool
    seldonian_safety_adapter_status: Literal["passed", "failed", "not_evaluated"] = "not_evaluated"
    deterministic: Literal[True] = True
    certified_at: datetime

    @field_validator("claim_id")
    @classmethod
    def cert_result_claim_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "claim_id")

    @field_validator("missing_requirements", "reasons")
    @classmethod
    def cert_result_lists_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        allow_empty = (info.field_name or "") == "missing_requirements"
        return _unique_non_empty(value, field_name=info.field_name or "certification_list", allow_empty=allow_empty)

    @field_validator("checklist")
    @classmethod
    def cert_checklist_not_empty(cls, value: list[CertificationChecklistItem]) -> list[CertificationChecklistItem]:
        if not value:
            raise ValueError("certification checklist must not be empty")
        names = [item.name for item in value]
        if len(names) != len(set(names)):
            raise ValueError("certification checklist names must be unique")
        return value

    @field_validator("certified_at")
    @classmethod
    def cert_result_time_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="certified_at")

    @model_validator(mode="after")
    def cert_consistency(self) -> ExperimentCertificationResult:
        if self.certified and self.candidate_tier not in {EvidenceTier.L3, EvidenceTier.L4}:
            raise ValueError("certified result must be L3 or L4")
        if self.status == "certified" and not self.certified:
            raise ValueError("certified status requires certified=true")
        if self.status == "rejected" and self.certified:
            raise ValueError("rejected status requires certified=false")
        return self


class EvidenceRegistryRecord(VersionedModel):
    claim_id: StrictId
    claim: EvidenceClaim
    status: EvidenceClaimStatus
    artifact_hashes: list[Ref] = Field(default_factory=list)
    content_hash: Ref
    received_at: datetime
    status_reasons: list[Name] = Field(default_factory=list)
    tier_ceiling: EvidenceTier | None = None
    classification: TierClassificationResult | None = None
    trust_assessment: EvidenceTrustAssessment | None = None
    certification: ExperimentCertificationResult | None = None
    ledger_event_ids: list[StrictId] = Field(default_factory=list)

    @field_validator("claim_id")
    @classmethod
    def claim_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "claim_id")

    @field_validator("artifact_hashes")
    @classmethod
    def artifact_hashes_are_sha256(cls, value: list[str]) -> list[str]:
        hashes = _unique_non_empty(value, field_name="artifact_hashes", allow_empty=True)
        for item in hashes:
            if not _SHA256_RE.match(item):
                raise ValueError("artifact_hashes must use sha256:<64 hex chars>")
        return hashes

    @field_validator("content_hash")
    @classmethod
    def content_hash_is_sha256(cls, value: str) -> str:
        if not _SHA256_RE.match(value):
            raise ValueError("content_hash must use sha256:<64 hex chars>")
        return value

    @field_validator("received_at")
    @classmethod
    def received_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="received_at")

    @field_validator("status_reasons")
    @classmethod
    def status_reasons_are_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="status_reasons", allow_empty=True)

    @field_validator("ledger_event_ids")
    @classmethod
    def ledger_event_ids_have_prefix(cls, value: list[str]) -> list[str]:
        ids = _unique_non_empty(value, field_name="ledger_event_ids", allow_empty=True)
        for event_id in ids:
            _require_prefix(event_id, "event_id")
        return ids

    @model_validator(mode="after")
    def claim_id_matches_nested_claim(self) -> EvidenceRegistryRecord:
        if self.claim_id != self.claim.claim_id:
            raise ValueError("claim_id must match nested claim.claim_id")
        return self


class WarrantCaps(DomainModel):
    max_discount_pct: float | None = Field(default=None, ge=0, le=1)
    max_population_pct: float | None = Field(default=None, ge=0, le=100)
    max_budget: float | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def at_least_one_cap(self) -> WarrantCaps:
        if self.max_discount_pct is None and self.max_population_pct is None and self.max_budget is None:
            raise ValueError("at least one cap is required")
        return self


class KillSwitch(DomainModel):
    net_margin_drop_pp: float | None = Field(default=None, ge=0)
    defect_rate_increase_pp: float | None = Field(default=None, ge=0)
    duration_days: int = Field(..., ge=1, le=90)


class WarrantToken(VersionedModel):
    warrant_id: StrictId
    claim_id: StrictId
    tier: EvidenceTier
    issuer: Name
    reviewer: Name | None = None
    scope: WarrantScope
    caps: WarrantCaps
    allowed_action_classes: list[ActionClass]
    valid_from: datetime
    valid_until: datetime
    kill_switch: KillSwitch | None = None
    evidence_artifact_hashes: list[Ref]
    policy_constraints: list[Name] = Field(default_factory=list)
    signature: Text
    revoked: bool = False
    synthetic_evidence: bool = True
    semantic_manifest_hashes: dict[Ref, Ref] = Field(default_factory=dict)
    quality_report_hashes: dict[Ref, Ref] = Field(default_factory=dict)
    lineage_event_hashes: dict[Ref, Ref] = Field(default_factory=dict)

    @field_validator("warrant_id")
    @classmethod
    def warrant_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "warrant_id")

    @field_validator("claim_id")
    @classmethod
    def claim_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "claim_id")

    @field_validator("allowed_action_classes")
    @classmethod
    def allowed_action_classes_non_empty(cls, value: list[ActionClass]) -> list[ActionClass]:
        if not value:
            raise ValueError("allowed_action_classes must not be empty")
        return list(dict.fromkeys(value))

    @field_validator("valid_from", "valid_until")
    @classmethod
    def warrant_times_are_tz_aware(cls, value: datetime, info: ValidationInfo) -> datetime:
        return _require_tz_aware(value, field_name=info.field_name or "datetime")

    @field_validator("evidence_artifact_hashes")
    @classmethod
    def hashes_are_sha256(cls, value: list[str]) -> list[str]:
        hashes = _unique_non_empty(value, field_name="evidence_artifact_hashes")
        for item in hashes:
            if not _SHA256_RE.match(item):
                raise ValueError("evidence_artifact_hashes must use sha256:<64 hex chars>")
        return hashes

    @field_validator("policy_constraints")
    @classmethod
    def policy_constraints_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="policy_constraints", allow_empty=True)

    @field_validator("semantic_manifest_hashes", "quality_report_hashes", "lineage_event_hashes")
    @classmethod
    def warrant_trust_hashes_are_sha256(cls, value: dict[str, str], info: ValidationInfo) -> dict[str, str]:
        for key, item in value.items():
            if not key.strip():
                raise ValueError(f"{info.field_name or 'hash_map'} contains empty key")
            if not _SHA256_RE.match(item):
                raise ValueError(f"{info.field_name or 'hash_map'} values must use sha256:<64 hex chars>")
        return dict(sorted(value.items()))

    @model_validator(mode="after")
    def valid_until_after_valid_from(self) -> WarrantToken:
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be after valid_from")
        return self




class WarrantIssueRequest(VersionedModel):
    claim_id: StrictId
    issuer: Name
    reviewer: Name | None = None
    requested_tier: EvidenceTier | None = None
    scope: WarrantScope
    caps: WarrantCaps
    allowed_action_classes: list[ActionClass]
    valid_from: datetime | None = None
    valid_until: datetime
    kill_switch: KillSwitch | None = None
    policy_constraints: list[Name] = Field(default_factory=list)

    @field_validator("claim_id")
    @classmethod
    def claim_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "claim_id")

    @field_validator("allowed_action_classes")
    @classmethod
    def allowed_action_classes_non_empty(cls, value: list[ActionClass]) -> list[ActionClass]:
        if not value:
            raise ValueError("allowed_action_classes must not be empty")
        return list(dict.fromkeys(value))

    @field_validator("valid_from", "valid_until")
    @classmethod
    def issue_times_are_tz_aware(cls, value: datetime | None, info: ValidationInfo) -> datetime | None:
        if value is None:
            return None
        return _require_tz_aware(value, field_name=info.field_name or "datetime")

    @field_validator("policy_constraints")
    @classmethod
    def policy_constraints_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="policy_constraints", allow_empty=True)


class WarrantVerificationResult(VersionedModel):
    warrant_id: StrictId
    valid: bool
    signature_valid: bool
    revoked: bool
    expired: bool
    issuer_authorized: bool
    reasons: list[Name]
    verified_at: datetime

    @field_validator("warrant_id")
    @classmethod
    def warrant_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "warrant_id")

    @field_validator("reasons")
    @classmethod
    def reasons_are_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="reasons", allow_empty=True)

    @field_validator("verified_at")
    @classmethod
    def verified_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="verified_at")


class WarrantRevocationRequest(DomainModel):
    reason: Text
    revoked_by: Name


_ALLOWED_BLAST_DIMENSIONS = {
    "money",
    "reversibility",
    "automation",
    "population",
    "regulation",
    "privileges",
    "externality",
    "frequency",
}
_MUTATING_ACTION_PREFIXES = ("create_", "update_", "freeze_", "annotate_", "schedule_", "auto_")
_OUTSIDE_MVP_ACTION_TOKENS = (
    "price",
    "pricing",
    "discount",
    "customer",
    "contact_customer",
    "email_customer",
    "customer_tier",
    "inventory",
    "campaign",
    "order",
)


class ActionTypeRegistration(VersionedModel):
    action_type: Name
    domain: DomainName
    executor: Name
    owner: Name
    blast_dimensions: dict[str, BlastLevel]
    required_tier_default: EvidenceTier
    allowed_modes: list[EnforcementMode]
    caps: WarrantCaps | None = None
    required_fields: list[Name] = Field(default_factory=list)
    reversibility_plan: Text
    emergency_override_policy: Text
    requires_pep: bool = True
    regulated: bool = False
    person_impacting: bool = False

    @field_validator("blast_dimensions")
    @classmethod
    def blast_dimensions_are_known_and_complete(cls, value: dict[str, BlastLevel]) -> dict[str, BlastLevel]:
        if not value:
            raise ValueError("blast_dimensions must not be empty")
        keys = {key.strip() for key in value}
        unknown = keys - _ALLOWED_BLAST_DIMENSIONS
        missing = _ALLOWED_BLAST_DIMENSIONS - keys
        if unknown:
            raise ValueError(f"unknown blast dimensions: {sorted(unknown)}")
        if missing:
            raise ValueError(f"missing blast dimensions: {sorted(missing)}")
        return {key.strip(): level for key, level in value.items()}

    @field_validator("allowed_modes")
    @classmethod
    def allowed_modes_are_non_empty(cls, value: list[EnforcementMode]) -> list[EnforcementMode]:
        if not value:
            raise ValueError("allowed_modes must not be empty")
        return list(dict.fromkeys(value))

    @field_validator("required_fields")
    @classmethod
    def required_fields_are_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="required_fields", allow_empty=True)

    @model_validator(mode="after")
    def pep_is_required_for_mutating_actions(self) -> ActionTypeRegistration:
        privileges = str(self.blast_dimensions.get("privileges"))
        normalized = self.action_type.lower()
        mutating_shape = normalized.startswith(_MUTATING_ACTION_PREFIXES) or any(
            token in normalized for token in _OUTSIDE_MVP_ACTION_TOKENS
        )
        if not self.requires_pep and (privileges != BlastLevel.LOW.value or mutating_shape):
            raise ValueError("mutating actions require PEP")
        return self


class ActionTypeRecord(VersionedModel):
    registration: ActionTypeRegistration
    content_hash: Ref
    registered_at: datetime

    @field_validator("registered_at")
    @classmethod
    def registered_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="registered_at")


class DomainModeConfig(VersionedModel):
    domain: DomainName
    mode: EnforcementMode
    version: int = Field(..., ge=1)
    updated_by: Actor
    reason: Text
    approval_ticket: Name
    updated_at: datetime
    max_cache_ttl_seconds: int = Field(default=300, ge=1, le=86_400)
    hard_deny_action_classes: list[ActionClass] = Field(default_factory=lambda: [ActionClass.A5])

    @field_validator("updated_at")
    @classmethod
    def updated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="updated_at")

    @field_validator("hard_deny_action_classes")
    @classmethod
    def hard_deny_classes_unique(cls, value: list[ActionClass]) -> list[ActionClass]:
        return list(dict.fromkeys(value))


class DomainModeChangeRequest(VersionedModel):
    mode: EnforcementMode
    changed_by: Actor
    reason: Text
    approval_ticket: Name | None = None
    max_cache_ttl_seconds: int = Field(default=300, ge=1, le=86_400)
    hard_deny_action_classes: list[ActionClass] = Field(default_factory=lambda: [ActionClass.A5])

    @model_validator(mode="after")
    def approval_is_required(self) -> DomainModeChangeRequest:
        if self.approval_ticket is None or not self.approval_ticket.strip():
            raise ValueError("mode change requires approval_ticket")
        return self


class DomainModeResolution(VersionedModel):
    domain: DomainName
    requested_mode: EnforcementMode | None = None
    effective_mode: EnforcementMode
    configured: bool
    config_version: int | None = Field(default=None, ge=1)
    stale: bool = False
    reasons: list[Name]
    resolved_at: datetime

    @field_validator("reasons")
    @classmethod
    def reasons_are_non_empty(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="mode_resolution_reasons")

    @field_validator("resolved_at")
    @classmethod
    def resolved_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="resolved_at")


class BlastDimensionAssessment(DomainModel):
    dimension: Name
    level: BlastLevel
    reason: Name


class ActionClassificationRequest(VersionedModel):
    action: ActionManifest
    self_declared_action_class: ActionClass | None = None
    domain_mode: EnforcementMode = EnforcementMode.OBSERVE


class BlastClassificationResult(VersionedModel):
    action_id: StrictId
    action_type: Name
    action_class: ActionClass
    blast_radius: BlastLevel
    required_tier: EvidenceTier
    dimension_assessments: list[BlastDimensionAssessment]
    reasons: list[Name]
    obligations: list[Name] = Field(default_factory=list)
    policy_actions: list[Name] = Field(default_factory=list)
    registered_action_type: bool
    aggregate_budget: float | None = Field(default=None, ge=0)
    deterministic: Literal[True] = True
    classified_at: datetime

    @field_validator("action_id")
    @classmethod
    def action_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "action_id")

    @field_validator("dimension_assessments")
    @classmethod
    def dimension_assessments_non_empty(cls, value: list[BlastDimensionAssessment]) -> list[BlastDimensionAssessment]:
        if not value:
            raise ValueError("dimension_assessments must not be empty")
        return value

    @field_validator("reasons", "obligations", "policy_actions")
    @classmethod
    def classification_lists_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        allow_empty = (info.field_name or "") != "reasons"
        return _unique_non_empty(value, field_name=info.field_name or "classification_list", allow_empty=allow_empty)

    @field_validator("classified_at")
    @classmethod
    def classified_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="classified_at")


class ExpectedEffect(DomainModel):
    metric: MetricName
    direction: EffectDirection


class ActionManifest(VersionedModel):
    action_id: StrictId
    action_type: Name
    domain: DomainName
    requested_by: Actor
    autonomy: AutonomyLevel
    execution_mode: ExecutionEnvironment
    scope: ActionScope
    parameters: dict[str, JsonScalar] = Field(default_factory=dict)
    warrant_refs: list[StrictId] = Field(default_factory=list)
    reversibility: Reversibility
    expected_effect: ExpectedEffect | None = None
    idempotency_key: StrictId
    created_at: datetime

    @field_validator("action_id")
    @classmethod
    def action_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "action_id")

    @field_validator("idempotency_key")
    @classmethod
    def idempotency_key_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "idempotency_key")

    @field_validator("warrant_refs")
    @classmethod
    def warrant_refs_have_prefix(cls, value: list[str]) -> list[str]:
        refs = _unique_non_empty(value, field_name="warrant_refs", allow_empty=True)
        for ref in refs:
            _require_prefix(ref, "warrant_id")
        return refs

    @field_validator("parameters")
    @classmethod
    def parameters_are_flat_and_safe(cls, value: dict[str, JsonScalar]) -> dict[str, JsonScalar]:
        clean: dict[str, JsonScalar] = {}
        for raw_key, raw_param in value.items():
            key = raw_key.strip()
            if not key:
                raise ValueError("parameter keys must not be empty")
            if isinstance(raw_param, float | int):
                lowered_key = key.lower()
                if any(token in lowered_key for token in _MONEY_KEYS) and raw_param < 0:
                    raise ValueError(f"{key} must be non-negative")
                if lowered_key in _PERCENT_KEYS and not 0 <= float(raw_param) <= 1:
                    raise ValueError(f"{key} must be in [0, 1]")
            clean[key] = raw_param
        return clean

    @field_validator("created_at")
    @classmethod
    def created_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="created_at")


class AuthorizationContext(DomainModel):
    time: datetime
    mode: EnforcementMode
    environment: ExecutionEnvironment
    policy_bundle_id: Name | None = None

    @field_validator("time")
    @classmethod
    def time_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="time")


class AuthorizationRequest(VersionedModel):
    request_id: StrictId
    subject: Actor
    action: ActionManifest
    warrant: WarrantToken | None = None
    context: AuthorizationContext

    @field_validator("request_id")
    @classmethod
    def request_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "request_id")


class AuthorizationDecision(VersionedModel):
    decision_id: StrictId
    action_id: StrictId
    decision: DecisionType
    reasons: list[Name]
    obligations: list[Name] = Field(default_factory=list)
    degraded_action: ActionManifest | None = None
    policy_bundle_id: Name
    policy_commit_sha: Name | None = None
    policy_input_hash: Ref | None = None
    policy_result_hash: Ref | None = None
    evaluated_at: datetime

    @field_validator("decision_id")
    @classmethod
    def decision_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "decision_id")

    @field_validator("action_id")
    @classmethod
    def action_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "action_id")

    @field_validator("reasons")
    @classmethod
    def reasons_are_non_empty(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="reasons")

    @field_validator("obligations")
    @classmethod
    def obligations_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="obligations", allow_empty=True)

    @field_validator("evaluated_at")
    @classmethod
    def evaluated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="evaluated_at")


class AuditEvent(VersionedModel):
    event_id: StrictId
    event_type: AuditEventType
    aggregate_id: StrictId
    occurred_at: datetime
    actor: Actor
    payload_ref: Ref | None = None
    payload_hash: Ref
    metadata: dict[str, JsonScalar] = Field(default_factory=dict)

    @field_validator("event_id")
    @classmethod
    def event_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "event_id")

    @field_validator("occurred_at")
    @classmethod
    def occurred_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="occurred_at")

    @field_validator("payload_hash")
    @classmethod
    def payload_hash_is_sha256(cls, value: str) -> str:
        if not _SHA256_RE.match(value):
            raise ValueError("payload_hash must use sha256:<64 hex chars>")
        return value


class LedgerRecord(VersionedModel):
    """Stored append-only ledger record wrapping an immutable audit event."""

    sequence: int = Field(..., ge=1)
    event: AuditEvent
    previous_event_hash: Ref | None = None
    event_hash: Ref
    redacted: bool = False
    stored_payload_ref: Ref | None = None
    recorded_at: datetime

    @field_validator("previous_event_hash", "event_hash")
    @classmethod
    def ledger_hashes_are_sha256(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is None:
            return None
        if not _SHA256_RE.match(value):
            raise ValueError(f"{info.field_name or 'hash'} must use sha256:<64 hex chars>")
        return value

    @field_validator("recorded_at")
    @classmethod
    def recorded_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="recorded_at")


class LedgerIntegrityReport(VersionedModel):
    valid: bool
    event_count: int = Field(..., ge=0)
    max_sequence_issued: int = Field(..., ge=0)
    last_event_hash: Ref | None = None
    failures: list[Name] = Field(default_factory=list)
    verified_at: datetime

    @field_validator("last_event_hash")
    @classmethod
    def last_event_hash_is_sha256(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _SHA256_RE.match(value):
            raise ValueError("last_event_hash must use sha256:<64 hex chars>")
        return value

    @field_validator("failures")
    @classmethod
    def failures_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="failures", allow_empty=True)

    @field_validator("verified_at")
    @classmethod
    def verified_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="verified_at")


class LedgerExport(VersionedModel):
    exported_at: datetime
    event_count: int = Field(..., ge=0)
    last_event_hash: Ref | None = None
    records: list[LedgerRecord]

    @field_validator("exported_at")
    @classmethod
    def exported_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="exported_at")


class LedgerCorrectionRequest(VersionedModel):
    target_event_id: StrictId
    reason: Text
    corrected_by: Actor
    correction_payload: dict[str, JsonScalar] = Field(default_factory=dict)

    @field_validator("target_event_id")
    @classmethod
    def target_event_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "event_id")


class AuthorizationReplayRequest(DomainModel):
    expected_decision: AuthorizationDecision | None = None


class AuthorizationReplayResult(VersionedModel):
    decision_id: StrictId
    found: bool
    reproduced: bool
    integrity_valid: bool
    original_payload_hash: Ref | None = None
    expected_payload_hash: Ref | None = None
    policy_input_hash: Ref | None = None
    policy_result_hash: Ref | None = None
    reasons: list[Name]
    replayed_at: datetime

    @field_validator("decision_id")
    @classmethod
    def decision_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "decision_id")

    @field_validator("original_payload_hash", "expected_payload_hash", "policy_input_hash", "policy_result_hash")
    @classmethod
    def replay_hashes_are_sha256(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is None:
            return None
        if not _SHA256_RE.match(value):
            raise ValueError(f"{info.field_name or 'hash'} must use sha256:<64 hex chars>")
        return value

    @field_validator("reasons")
    @classmethod
    def replay_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="replay_reasons")

    @field_validator("replayed_at")
    @classmethod
    def replayed_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="replayed_at")


class ManualOverrideRequest(VersionedModel):
    target_decision_id: StrictId
    action_id: StrictId
    requested_by: Actor
    reason: Text | None = None
    expires_at: datetime | None = None
    dual_approval: bool = False

    @field_validator("target_decision_id")
    @classmethod
    def target_decision_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "decision_id")

    @field_validator("action_id")
    @classmethod
    def override_action_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "action_id")

    @field_validator("expires_at")
    @classmethod
    def override_expiry_is_tz_aware(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _require_tz_aware(value, field_name="expires_at")


class ManualOverrideResult(VersionedModel):
    accepted: bool
    event_id: StrictId
    target_decision_id: StrictId
    reasons: list[Name]
    evaluated_at: datetime

    @field_validator("event_id")
    @classmethod
    def override_event_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "event_id")

    @field_validator("target_decision_id")
    @classmethod
    def override_decision_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "decision_id")

    @field_validator("reasons")
    @classmethod
    def override_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="override_reasons")

    @field_validator("evaluated_at")
    @classmethod
    def override_evaluated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="evaluated_at")


class ProbePlan(VersionedModel):
    probe_id: StrictId
    source_decision_id: StrictId
    action_id: StrictId
    probe_type: ProbeType
    objective: Text
    scope: ActionScope | EvidenceScope
    duration_days: int = Field(..., ge=1, le=180)
    max_population_pct: float | None = Field(default=None, ge=0, le=100)
    max_budget: float | None = Field(default=None, ge=0)
    requirements: list[Name]
    block_reason: Text | None = None
    created_at: datetime

    @field_validator("probe_id")
    @classmethod
    def probe_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "probe_id")

    @field_validator("source_decision_id")
    @classmethod
    def source_decision_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "decision_id")

    @field_validator("action_id")
    @classmethod
    def action_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "action_id")

    @field_validator("requirements")
    @classmethod
    def requirements_are_non_empty(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="requirements")

    @field_validator("created_at")
    @classmethod
    def created_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="created_at")


class ProbeRecommendationRequest(VersionedModel):
    """Request a concrete, bounded path to raise evidence or reduce blast-radius.

    The probe engine is intentionally template-based in MVP. It must never claim that a
    probe is mathematically optimal; it either returns bounded next steps or BLOCK.
    """

    source_decision: AuthorizationDecision
    action: ActionManifest
    current_tier: EvidenceTier | None = None
    target_tier: EvidenceTier | None = None
    sample_size: int | None = Field(default=None, ge=1)
    min_required_sample_size: int = Field(default=1000, ge=1)
    max_probe_budget: float | None = Field(default=None, ge=0)
    max_probe_population_pct: float | None = Field(default=5.0, ge=0, le=100)
    legal_approval: bool = False
    regulated: bool = False
    person_impacting: bool = False
    high_externality: bool = False
    learning_dataset_ref: Ref | None = None
    evaluation_dataset_ref: Ref | None = None
    assignment_log_required: bool = True
    assignment_log_available: bool = True
    holdout_required: bool = True
    requested_templates: list[ProbeType] = Field(default_factory=list)
    created_at: datetime

    @field_validator("requested_templates")
    @classmethod
    def requested_templates_unique(cls, value: list[ProbeType]) -> list[ProbeType]:
        return list(dict.fromkeys(value))

    @field_validator("created_at")
    @classmethod
    def recommendation_created_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="created_at")

    @model_validator(mode="after")
    def decision_matches_action(self) -> ProbeRecommendationRequest:
        if self.source_decision.action_id != self.action.action_id:
            raise ValueError("source_decision.action_id must match action.action_id")
        return self


class ProbeTemplateSpec(VersionedModel):
    template_id: Name
    probe_type: ProbeType
    description: Text
    applicable_reasons: list[Name]
    requirements: list[Name]
    default_duration_days: int = Field(..., ge=1, le=180)
    default_max_population_pct: float | None = Field(default=None, ge=0, le=100)
    requires_assignment_log: bool = False
    requires_holdout: bool = False
    requires_legal_approval: bool = False
    high_externality_safe: bool = False

    @field_validator("applicable_reasons", "requirements")
    @classmethod
    def template_lists_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return _unique_non_empty(value, field_name=info.field_name or "template_list")


class ProbeRecommendationResult(VersionedModel):
    source_decision_id: StrictId
    action_id: StrictId
    status: Literal["recommended", "blocked"]
    probe_plans: list[ProbePlan]
    reasons: list[Name]
    selected_template_ids: list[Name] = Field(default_factory=list)
    mathematical_optimality_claimed: Literal[False] = False
    generated_at: datetime

    @field_validator("source_decision_id")
    @classmethod
    def result_decision_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "decision_id")

    @field_validator("action_id")
    @classmethod
    def result_action_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "action_id")

    @field_validator("probe_plans")
    @classmethod
    def result_probe_plans_match_status(cls, value: list[ProbePlan], info: ValidationInfo) -> list[ProbePlan]:
        # Pydantic v2 field validators cannot reliably see status here; the model validator below
        # enforces the cross-field invariant. This validator keeps the type explicit.
        return value

    @field_validator("reasons", "selected_template_ids")
    @classmethod
    def result_lists_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        allow_empty = (info.field_name or "") == "selected_template_ids"
        return _unique_non_empty(value, field_name=info.field_name or "probe_result_list", allow_empty=allow_empty)

    @field_validator("generated_at")
    @classmethod
    def result_generated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="generated_at")

    @model_validator(mode="after")
    def recommendation_consistency(self) -> ProbeRecommendationResult:
        if self.status == "recommended" and not self.probe_plans:
            raise ValueError("recommended probe result must include at least one probe_plan")
        if self.status == "blocked" and self.probe_plans:
            raise ValueError("blocked probe result must not include executable probe plans")
        return self


class DecisionLease(VersionedModel):
    lease_id: StrictId
    decision_id: StrictId
    action_id: StrictId
    decision: DecisionType
    action_hash: Ref
    warrant_id: StrictId | None = None
    policy_result_hash: Ref | None = None
    issued_at: datetime
    expires_at: datetime
    decision_token: Text

    @field_validator("lease_id")
    @classmethod
    def lease_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "lease_id")

    @field_validator("decision_id")
    @classmethod
    def decision_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "decision_id")

    @field_validator("action_id")
    @classmethod
    def action_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "action_id")

    @field_validator("warrant_id")
    @classmethod
    def warrant_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "warrant_id")

    @field_validator("action_hash", "policy_result_hash")
    @classmethod
    def hashes_are_sha256(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is None:
            return None
        if not _SHA256_RE.match(value):
            raise ValueError(f"{info.field_name or 'hash'} must use sha256:<64 hex chars>")
        return value

    @field_validator("issued_at", "expires_at")
    @classmethod
    def lease_times_are_tz_aware(cls, value: datetime, info: ValidationInfo) -> datetime:
        return _require_tz_aware(value, field_name=info.field_name or "datetime")

    @model_validator(mode="after")
    def expires_after_issued(self) -> DecisionLease:
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")
        return self


class ExecutionRequest(VersionedModel):
    action: ActionManifest
    warrant: WarrantToken | None = None
    context: AuthorizationContext
    lease_seconds: int = Field(default=30, ge=1, le=3600)
    dry_run: bool = False


class ExecutionResult(VersionedModel):
    execution_id: StrictId
    action_id: StrictId
    idempotency_key: StrictId
    status: ExecutionStatus
    decision_id: StrictId | None = None
    lease_id: StrictId | None = None
    reasons: list[Name]
    obligations: list[Name] = Field(default_factory=list)
    executed_action: ActionManifest | None = None
    probe_plan: ProbePlan | None = None
    output: dict[str, JsonScalar] = Field(default_factory=dict)
    executed_at: datetime

    @field_validator("execution_id")
    @classmethod
    def execution_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "execution_id")

    @field_validator("action_id")
    @classmethod
    def action_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "action_id")

    @field_validator("idempotency_key")
    @classmethod
    def idempotency_key_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "idempotency_key")

    @field_validator("decision_id")
    @classmethod
    def decision_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "decision_id")

    @field_validator("lease_id")
    @classmethod
    def lease_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "lease_id")

    @field_validator("reasons", "obligations")
    @classmethod
    def execution_lists_are_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        allow_empty = (info.field_name or "") != "reasons"
        return _unique_non_empty(value, field_name=info.field_name or "execution_list", allow_empty=allow_empty)

    @field_validator("executed_at")
    @classmethod
    def executed_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="executed_at")



class WacrMetric(VersionedModel):
    scope_domain: DomainName | None = None
    weighted_ratio: float | None = Field(default=None, ge=0, le=1)
    covered_value: float = Field(..., ge=0)
    total_value: float = Field(..., ge=0)
    covered_action_count: int = Field(..., ge=0)
    included_action_count: int = Field(..., ge=0)
    excluded_action_count: int = Field(..., ge=0)
    duplicate_action_count: int = Field(..., ge=0)
    denominator_zero: bool
    value_policy: Literal["exclude_missing"] = "exclude_missing"
    notes: list[Name] = Field(default_factory=list)

    @field_validator("notes")
    @classmethod
    def wacr_notes_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="wacr_notes", allow_empty=True)


class ActionWarrantMapEntry(VersionedModel):
    action_id: StrictId
    action_type: Name
    domain: DomainName
    action_class: ActionClass
    decision: DecisionType
    automated: bool
    warrant_id: StrictId | None = None
    warrant_tier: EvidenceTier | None = None
    warrant_valid_until: datetime | None = None
    action_value: float | None = Field(default=None, ge=0)
    value_status: Name
    covered_by_sufficient_warrant: bool
    coverage_status: Name
    registered_action_type: bool
    reasons: list[Name]
    evaluated_at: datetime

    @field_validator("action_id")
    @classmethod
    def dashboard_action_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "action_id")

    @field_validator("warrant_id")
    @classmethod
    def dashboard_warrant_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "warrant_id")

    @field_validator("reasons")
    @classmethod
    def dashboard_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="dashboard_reasons", allow_empty=True)

    @field_validator("warrant_valid_until", "evaluated_at")
    @classmethod
    def dashboard_times_are_tz_aware(cls, value: datetime | None, info: ValidationInfo) -> datetime | None:
        if value is None:
            return None
        return _require_tz_aware(value, field_name=info.field_name or "datetime")


class HighBlastRiskEntry(VersionedModel):
    action_id: StrictId
    action_type: Name
    action_class: ActionClass
    warrant_id: StrictId | None = None
    reason: Name
    action_value: float | None = Field(default=None, ge=0)
    evaluated_at: datetime

    @field_validator("action_id")
    @classmethod
    def high_blast_action_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "action_id")

    @field_validator("warrant_id")
    @classmethod
    def high_blast_warrant_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "warrant_id")

    @field_validator("evaluated_at")
    @classmethod
    def high_blast_evaluated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="evaluated_at")


class DeniedActionSummary(VersionedModel):
    action_type: Name
    count: int = Field(..., ge=0)
    total_value: float = Field(..., ge=0)
    top_reasons: list[Name]

    @field_validator("top_reasons")
    @classmethod
    def denied_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="denied_reasons", allow_empty=True)


class ProbeOpportunitySummary(VersionedModel):
    action_type: Name
    count: int = Field(..., ge=0)
    total_value: float = Field(..., ge=0)
    suggested_probe_types: list[Name]

    @field_validator("suggested_probe_types")
    @classmethod
    def suggested_probe_types_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="suggested_probe_types", allow_empty=True)


class ExpiringWarrantSummary(VersionedModel):
    warrant_id: StrictId
    tier: EvidenceTier
    issuer: Name
    valid_until: datetime
    days_until_expiry: int
    expired: bool
    revoked: bool
    action_types: list[Name]

    @field_validator("warrant_id")
    @classmethod
    def expiring_warrant_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "warrant_id")

    @field_validator("valid_until")
    @classmethod
    def expiring_valid_until_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="valid_until")

    @field_validator("action_types")
    @classmethod
    def expiring_action_types_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="action_types")


class L2UsageSummary(VersionedModel):
    l2_warrant_count: int = Field(..., ge=0)
    l2_authorization_count: int = Field(..., ge=0)
    l2_to_a4_attempt_count: int = Field(..., ge=0)
    l2_probe_or_deny_count: int = Field(..., ge=0)
    warrant_ids: list[StrictId] = Field(default_factory=list)

    @field_validator("warrant_ids")
    @classmethod
    def l2_warrant_ids_have_prefix(cls, value: list[str]) -> list[str]:
        ids = _unique_non_empty(value, field_name="l2_warrant_ids", allow_empty=True)
        for warrant_id in ids:
            _require_prefix(warrant_id, "warrant_id")
        return ids


class GovernanceDashboardReport(VersionedModel):
    generated_at: datetime
    scope_domain: DomainName | None = None
    wacr: WacrMetric
    high_blast_no_warrant_count: int = Field(..., ge=0)
    high_blast_no_warrant: list[HighBlastRiskEntry]
    action_warrant_map: list[ActionWarrantMapEntry]
    top_denied_actions: list[DeniedActionSummary]
    top_probe_opportunities: list[ProbeOpportunitySummary]
    warrants_expiring_soon: list[ExpiringWarrantSummary]
    l2_usage: L2UsageSummary
    risk_flags: list[Name] = Field(default_factory=list)

    @field_validator("generated_at")
    @classmethod
    def dashboard_generated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="generated_at")

    @field_validator("risk_flags")
    @classmethod
    def dashboard_risk_flags_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="risk_flags", allow_empty=True)


class DashboardExport(VersionedModel):
    export_format: Literal["markdown", "csv"]
    content_type: Name
    content: str = Field(..., min_length=1, max_length=200000)
    generated_at: datetime

    @field_validator("generated_at")
    @classmethod
    def dashboard_export_generated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="generated_at")


class ToolDefinition(VersionedModel):
    """Registered tool contract exposed to an agent through NOVA-AUTH gateway."""

    tool_name: Name
    action_type: Name
    domain: DomainName
    description: Text
    mutating: bool
    requires_warrant: bool = True
    required_args: list[Name] = Field(default_factory=list)
    sandbox_only: bool = True
    http_tool: bool = False
    allowed_hosts: list[Name] = Field(default_factory=list)

    @field_validator("required_args", "allowed_hosts")
    @classmethod
    def tool_lists_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return _unique_non_empty(value, field_name=info.field_name or "tool_list", allow_empty=True)


class AgentToolCallRequest(VersionedModel):
    """Agent tool-call envelope. The gateway builds the ActionManifest; agents cannot self-authorize."""

    tool_call_id: StrictId
    tool_name: Name
    agent: Actor
    arguments: dict[str, JsonScalar] = Field(default_factory=dict)
    warrant: WarrantToken | None = None
    context: AuthorizationContext
    dry_run: bool = False
    parent_tool_call_id: StrictId | None = None
    prompt_context: str | None = Field(default=None, max_length=4000)
    memory_context: dict[str, JsonScalar] = Field(default_factory=dict)
    created_at: datetime

    @field_validator("tool_call_id")
    @classmethod
    def tool_call_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "tool_call_id")

    @field_validator("parent_tool_call_id")
    @classmethod
    def parent_tool_call_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "tool_call_id")

    @field_validator("arguments", "memory_context")
    @classmethod
    def tool_contexts_are_flat(cls, value: dict[str, JsonScalar], info: ValidationInfo) -> dict[str, JsonScalar]:
        clean: dict[str, JsonScalar] = {}
        for raw_key, raw_value in value.items():
            key = raw_key.strip()
            if not key:
                raise ValueError(f"{info.field_name or 'context'} keys must not be empty")
            clean[key] = raw_value
        return clean

    @field_validator("created_at")
    @classmethod
    def tool_created_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="created_at")

    @model_validator(mode="after")
    def agent_actor_required(self) -> AgentToolCallRequest:
        if str(self.agent.type) != ActorType.AGENT.value:
            raise ValueError("agent tool calls require actor type='agent'")
        return self


class AgentToolCallResult(VersionedModel):
    tool_call_id: StrictId
    tool_name: Name
    status: ExecutionStatus
    reasons: list[Name]
    action_manifest: ActionManifest | None = None
    execution_result: ExecutionResult | None = None
    output: dict[str, JsonScalar] = Field(default_factory=dict)
    created_at: datetime

    @field_validator("tool_call_id")
    @classmethod
    def result_tool_call_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "tool_call_id")

    @field_validator("reasons")
    @classmethod
    def result_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="agent_tool_result_reasons")

    @field_validator("created_at")
    @classmethod
    def result_created_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="created_at")


class PilotCaseResult(VersionedModel):
    case_id: Name
    objective: Text
    expected_decision: DecisionType | None = None
    actual_decision: DecisionType | None = None
    expected_execution_status: ExecutionStatus | None = None
    actual_execution_status: ExecutionStatus | None = None
    claim_id: StrictId | None = None
    warrant_id: StrictId | None = None
    action_id: StrictId | None = None
    decision_id: StrictId | None = None
    execution_id: StrictId | None = None
    probe_id: StrictId | None = None
    replay_reproduced: bool | None = None
    passed: bool
    reasons: list[Name]

    @field_validator("claim_id")
    @classmethod
    def pilot_claim_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "claim_id")

    @field_validator("warrant_id")
    @classmethod
    def pilot_warrant_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "warrant_id")

    @field_validator("action_id")
    @classmethod
    def pilot_action_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "action_id")

    @field_validator("decision_id")
    @classmethod
    def pilot_decision_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "decision_id")

    @field_validator("execution_id")
    @classmethod
    def pilot_execution_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "execution_id")

    @field_validator("probe_id")
    @classmethod
    def pilot_probe_id_has_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_prefix(value, "probe_id")

    @field_validator("reasons")
    @classmethod
    def pilot_case_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="pilot_case_reasons")


class PilotRunResult(VersionedModel):
    domain: DomainName
    generated_at: datetime
    all_passed: bool
    cases: list[PilotCaseResult]
    wacr: WacrMetric
    ledger_event_count: int = Field(..., ge=0)
    ledger_integrity_valid: bool
    executed_count: int = Field(..., ge=0)
    replay_reproduced_count: int = Field(..., ge=0)
    risk_flags: list[Name] = Field(default_factory=list)
    summary: list[Name]

    @field_validator("generated_at")
    @classmethod
    def pilot_generated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="generated_at")

    @field_validator("cases")
    @classmethod
    def pilot_cases_non_empty(cls, value: list[PilotCaseResult]) -> list[PilotCaseResult]:
        if not value:
            raise ValueError("pilot run must include at least one case")
        case_ids = [case.case_id for case in value]
        if len(case_ids) != len(set(case_ids)):
            raise ValueError("pilot case ids must be unique")
        return value

    @field_validator("risk_flags", "summary")
    @classmethod
    def pilot_lists_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        allow_empty = (info.field_name or "") == "risk_flags"
        return _unique_non_empty(value, field_name=info.field_name or "pilot_list", allow_empty=allow_empty)

    @model_validator(mode="after")
    def all_passed_matches_cases(self) -> PilotRunResult:
        if self.all_passed != all(case.passed for case in self.cases):
            raise ValueError("all_passed must equal all(case.passed)")
        return self


class KeyRotationRequest(VersionedModel):
    requested_by: Actor
    reason: Text
    retire_previous: bool = True
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def key_rotation_created_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="created_at")


class KeyRotationResult(VersionedModel):
    old_key_id: Name | None = None
    new_key_id: Name
    active_key_id: Name
    accepted: bool
    retired_key_ids: list[Name] = Field(default_factory=list)
    reasons: list[Name]
    rotated_at: datetime

    @field_validator("retired_key_ids", "reasons")
    @classmethod
    def key_rotation_lists_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        allow_empty = (info.field_name or "") == "retired_key_ids"
        return _unique_non_empty(value, field_name=info.field_name or "key_rotation_list", allow_empty=allow_empty)

    @field_validator("rotated_at")
    @classmethod
    def key_rotation_time_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="rotated_at")


class BackupSnapshot(VersionedModel):
    backup_id: StrictId
    created_at: datetime
    evidence_records: list[EvidenceRegistryRecord] = Field(default_factory=list)
    warrants: list[WarrantToken] = Field(default_factory=list)
    action_types: list[ActionTypeRecord] = Field(default_factory=list)
    domain_modes: list[DomainModeConfig] = Field(default_factory=list)
    ledger_export: LedgerExport
    snapshot_hash: Ref

    @field_validator("backup_id")
    @classmethod
    def backup_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "backup_id")

    @field_validator("snapshot_hash")
    @classmethod
    def snapshot_hash_is_sha256(cls, value: str) -> str:
        if not _SHA256_RE.match(value):
            raise ValueError("snapshot_hash must use sha256:<64 hex chars>")
        return value

    @field_validator("created_at")
    @classmethod
    def backup_created_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="created_at")


class BackupRestoreResult(VersionedModel):
    backup_id: StrictId
    restored: bool
    restored_counts: dict[Name, int]
    integrity_valid_after_restore: bool
    reasons: list[Name]
    restored_at: datetime

    @field_validator("backup_id")
    @classmethod
    def restore_backup_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "backup_id")

    @field_validator("restored_counts")
    @classmethod
    def restore_counts_non_negative(cls, value: dict[str, int]) -> dict[str, int]:
        for key, item in value.items():
            if not key.strip() or item < 0:
                raise ValueError("restored_counts keys must be non-empty and values non-negative")
        return dict(sorted(value.items()))

    @field_validator("reasons")
    @classmethod
    def restore_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="restore_reasons")

    @field_validator("restored_at")
    @classmethod
    def restore_time_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="restored_at")


class PerformanceBenchmarkRequest(VersionedModel):
    samples: int = Field(default=25, ge=1, le=1000)
    target_p95_ms: float = Field(default=50.0, gt=0)
    target_p99_ms: float = Field(default=100.0, gt=0)
    requested_by: Actor | None = None


class PerformanceBenchmarkResult(VersionedModel):
    run_id: StrictId
    samples: int = Field(..., ge=1)
    p50_ms: float = Field(..., ge=0)
    p95_ms: float = Field(..., ge=0)
    p99_ms: float = Field(..., ge=0)
    target_p95_ms: float = Field(..., gt=0)
    target_p99_ms: float = Field(..., gt=0)
    passed: bool
    reasons: list[Name]
    run_at: datetime

    @field_validator("run_id")
    @classmethod
    def perf_run_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "run_id")

    @field_validator("reasons")
    @classmethod
    def perf_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="performance_reasons")

    @field_validator("run_at")
    @classmethod
    def perf_run_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="run_at")


class ChaosScenarioRequest(VersionedModel):
    scenario: Literal["opa_restart", "network_partition", "db_failover", "cache_expired", "clock_skew"]
    requested_by: Actor | None = None
    expected_fail_closed: bool = True
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def chaos_created_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="created_at")


class ChaosScenarioResult(VersionedModel):
    run_id: StrictId
    scenario: Literal["opa_restart", "network_partition", "db_failover", "cache_expired", "clock_skew"]
    passed: bool
    fail_closed_verified: bool
    reasons: list[Name]
    run_at: datetime

    @field_validator("run_id")
    @classmethod
    def chaos_run_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "run_id")

    @field_validator("reasons")
    @classmethod
    def chaos_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="chaos_reasons")

    @field_validator("run_at")
    @classmethod
    def chaos_run_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="run_at")


class SecurityAssessmentResult(VersionedModel):
    assessment_id: StrictId
    replay_attack_blocked: bool
    privilege_escalation_blocked: bool
    policy_bundle_tamper_detected: bool
    event_tamper_detected: bool
    high_qps_denial_stable: bool
    action_flood_caps_enforced: bool
    low_tier_laundering_blocked: bool
    passed: bool
    reasons: list[Name]
    assessed_at: datetime

    @field_validator("assessment_id")
    @classmethod
    def security_assessment_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "assessment_id")

    @field_validator("reasons")
    @classmethod
    def security_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="security_reasons")

    @field_validator("assessed_at")
    @classmethod
    def security_assessed_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="assessed_at")


class PolicyReviewRequest(VersionedModel):
    policy_bundle_id: Name
    policy_commit_sha: Name
    reviewed_by: Actor
    approved: bool
    reason: Text
    expires_at: datetime
    reviewed_at: datetime

    @field_validator("expires_at", "reviewed_at")
    @classmethod
    def policy_review_times_tz(cls, value: datetime, info: ValidationInfo) -> datetime:
        return _require_tz_aware(value, field_name=info.field_name or "datetime")


class PolicyReviewResult(VersionedModel):
    review_id: StrictId
    accepted: bool
    policy_bundle_id: Name
    reasons: list[Name]
    reviewed_at: datetime

    @field_validator("review_id")
    @classmethod
    def policy_review_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "review_id")

    @field_validator("reasons")
    @classmethod
    def policy_review_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="policy_review_reasons")

    @field_validator("reviewed_at")
    @classmethod
    def policy_review_result_time_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="reviewed_at")


class ProductionReadinessCriterion(DomainModel):
    name: Name
    passed: bool
    severity: Literal["blocker", "warning"]
    evidence: list[Name]

    @field_validator("evidence")
    @classmethod
    def readiness_evidence_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="readiness_evidence")


class ProductionReadinessReport(VersionedModel):
    report_id: StrictId
    overall_status: Literal["pass", "fail", "conditional"]
    blockers: int = Field(..., ge=0)
    warnings: int = Field(..., ge=0)
    criteria: list[ProductionReadinessCriterion]
    generated_at: datetime

    @field_validator("report_id")
    @classmethod
    def readiness_report_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "report_id")

    @field_validator("criteria")
    @classmethod
    def readiness_criteria_not_empty(cls, value: list[ProductionReadinessCriterion]) -> list[ProductionReadinessCriterion]:
        if not value:
            raise ValueError("readiness criteria must not be empty")
        names = [item.name for item in value]
        if len(names) != len(set(names)):
            raise ValueError("readiness criterion names must be unique")
        return value

    @field_validator("generated_at")
    @classmethod
    def readiness_generated_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="generated_at")


class ServiceIdentityProbeRequest(VersionedModel):
    service_id: Name
    method: Name = "POST"
    path: Ref
    timestamp: datetime
    signature: Ref

    @field_validator("timestamp")
    @classmethod
    def service_identity_timestamp_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="timestamp")


class ServiceIdentityProbeResult(VersionedModel):
    accepted: bool
    service_id: Name | None = None
    reasons: list[Name]
    verified_at: datetime

    @field_validator("reasons")
    @classmethod
    def service_identity_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="service_identity_reasons")

    @field_validator("verified_at")
    @classmethod
    def service_identity_verified_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="verified_at")


class NetworkPolicyValidationResult(VersionedModel):
    valid: bool
    manifest_path: Ref
    reasons: list[Name]
    validated_at: datetime

    @field_validator("reasons")
    @classmethod
    def network_policy_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="network_policy_reasons")

    @field_validator("validated_at")
    @classmethod
    def network_policy_validated_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="validated_at")


ProofLevel = Literal[
    "none",
    "config_only",
    "self_attested_rejected",
    "active_verified",
    "active_failed",
    "signed_artifact_verified",
    "artifact_invalid",
]


class ProductionControlProof(VersionedModel):
    control: Literal["opa_policy_tests", "postgres_database", "network_policy", "service_identity"]
    passed: bool
    proof_level: ProofLevel
    repo_implemented: bool = True
    active_infra_verified: bool = False
    blocked_by_missing_infra: bool = False
    evidence: list[Ref]
    reasons: list[Name]
    checked_at: datetime

    @field_validator("evidence")
    @classmethod
    def production_control_evidence_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="production_control_evidence", allow_empty=True)

    @field_validator("reasons")
    @classmethod
    def production_control_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="production_control_reasons")

    @field_validator("checked_at")
    @classmethod
    def production_control_checked_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="checked_at")


class ProductionControlsStatus(VersionedModel):
    persistence_backend: Literal["memory", "desktop_sqlite", "postgres"]
    production_persistence_configured: bool
    opa_policy_tests_configured: bool
    opa_policy_tests_passed_or_binary_present: bool
    service_identity_required: bool
    service_identity_configured: bool
    network_policy_enforced: bool
    network_policy_valid: bool
    policy_proof_level: ProofLevel
    database_proof_level: ProofLevel
    service_identity_proof_level: ProofLevel
    network_policy_proof_level: ProofLevel
    self_attestation_rejected: bool
    active_or_signed_proofs_required: bool = True
    proofs: list[ProductionControlProof] = Field(default_factory=list)
    reasons: list[Name]
    checked_at: datetime

    @field_validator("proofs")
    @classmethod
    def production_controls_proofs_unique(cls, value: list[ProductionControlProof]) -> list[ProductionControlProof]:
        controls = [item.control for item in value]
        if len(controls) != len(set(controls)):
            raise ValueError("production control proofs must be unique by control")
        return value

    @field_validator("reasons")
    @classmethod
    def production_controls_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="production_controls_reasons")

    @field_validator("checked_at")
    @classmethod
    def production_controls_checked_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="checked_at")


class ReleaseAcceptanceCriterion(DomainModel):
    name: Name
    passed: bool
    severity: Literal["mvp_blocker", "production_blocker", "warning"]
    evidence: list[Name]

    @field_validator("evidence")
    @classmethod
    def release_acceptance_evidence_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="release_acceptance_evidence")


class ReleaseGap(DomainModel):
    gap_id: Name
    severity: Literal["production_blocker", "mvp_warning", "technical_debt"]
    description: Text
    required_before: Literal["production", "next_release", "scale_out"]
    evidence: list[Name]

    @field_validator("evidence")
    @classmethod
    def release_gap_evidence_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="release_gap_evidence")


class ReleaseCandidateReport(VersionedModel):
    report_id: StrictId
    release_name: Name
    mvp_status: Literal["accepted", "rejected"]
    mvp_accepted: bool
    repo_productionization_implemented: bool
    local_infra_verified: bool
    production_ready: bool
    release_gate_state: Literal[
        "mvp_rejected",
        "mvp_accepted",
        "repo_ready",
        "local_infra_verified",
        "production_ready",
    ]
    release_gate_reasons: list[Name]
    production_status: Literal["blocked", "conditional", "ready"]
    desktop_smb_ready: bool = False
    desktop_smb_status: Literal["blocked", "candidate", "ready"] = "blocked"
    desktop_smb_blockers: list[Name] = Field(default_factory=list)
    enterprise_production_ready: bool = False
    enterprise_production_status: Literal["blocked", "conditional", "ready"] = "blocked"
    enterprise_production_blockers: list[Name] = Field(default_factory=list)
    generated_at: datetime
    pilot_all_passed: bool
    security_assessment_passed: bool
    ledger_integrity_valid: bool
    replay_reproduced_count: int = Field(..., ge=0)
    wacr_weighted_ratio: float | None = Field(default=None, ge=0, le=1)
    production_readiness_status: Literal["pass", "fail", "conditional"]
    production_blockers: int = Field(..., ge=0)
    acceptance_criteria: list[ReleaseAcceptanceCriterion]
    gaps: list[ReleaseGap]
    evidence_package_refs: list[Name]
    summary: list[Name]

    @field_validator("report_id")
    @classmethod
    def release_report_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "report_id")

    @field_validator("generated_at")
    @classmethod
    def release_generated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="generated_at")

    @field_validator("acceptance_criteria")
    @classmethod
    def release_criteria_not_empty_unique(cls, value: list[ReleaseAcceptanceCriterion]) -> list[ReleaseAcceptanceCriterion]:
        if not value:
            raise ValueError("release acceptance criteria must not be empty")
        names = [criterion.name for criterion in value]
        if len(names) != len(set(names)):
            raise ValueError("release acceptance criterion names must be unique")
        return value

    @field_validator("gaps")
    @classmethod
    def release_gaps_unique(cls, value: list[ReleaseGap]) -> list[ReleaseGap]:
        ids = [gap.gap_id for gap in value]
        if len(ids) != len(set(ids)):
            raise ValueError("release gap ids must be unique")
        return value

    @field_validator("evidence_package_refs", "summary")
    @classmethod
    def release_lists_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return _unique_non_empty(value, field_name=info.field_name or "release_list")

    @field_validator("release_gate_reasons")
    @classmethod
    def release_gate_reasons_unique(cls, value: list[str]) -> list[str]:
        return _unique_non_empty(value, field_name="release_gate_reasons")

    @field_validator("desktop_smb_blockers", "enterprise_production_blockers")
    @classmethod
    def readiness_blockers_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return _unique_non_empty(
            value,
            field_name=info.field_name or "readiness_blockers",
            allow_empty=True,
        )

    @model_validator(mode="after")
    def release_status_matches_criteria(self) -> ReleaseCandidateReport:
        mvp_blockers_failed = any(
            not criterion.passed and criterion.severity == "mvp_blocker" for criterion in self.acceptance_criteria
        )
        if self.mvp_status == "accepted" and mvp_blockers_failed:
            raise ValueError("mvp_status cannot be accepted while an MVP blocker failed")
        if self.mvp_accepted != (self.mvp_status == "accepted"):
            raise ValueError("mvp_accepted must match mvp_status")
        if self.release_gate_state == "repo_ready" and not self.repo_productionization_implemented:
            raise ValueError("repo_ready release gate requires repo productionization")
        if self.release_gate_state == "local_infra_verified" and not self.local_infra_verified:
            raise ValueError("local_infra_verified release gate requires local infra proof")
        if self.release_gate_state == "production_ready" and not self.production_ready:
            raise ValueError("production_ready release gate requires production_ready=true")
        if self.production_ready and not (
            self.mvp_accepted
            and self.repo_productionization_implemented
            and self.local_infra_verified
            and self.production_status == "ready"
            and self.production_readiness_status == "pass"
            and self.production_blockers == 0
        ):
            raise ValueError("production_ready requires all release gates and production readiness")
        if self.production_status == "ready" and self.production_blockers > 0:
            raise ValueError("production_status cannot be ready while production_blockers > 0")
        if self.production_status == "ready" and not self.production_ready:
            raise ValueError("production_status=ready requires production_ready=true")
        if self.desktop_smb_ready and self.desktop_smb_status != "ready":
            raise ValueError("desktop_smb_ready requires desktop_smb_status=ready")
        if self.desktop_smb_status == "ready" and not self.desktop_smb_ready:
            raise ValueError("desktop_smb_status=ready requires desktop_smb_ready=true")
        if self.enterprise_production_ready and not self.production_ready:
            raise ValueError("enterprise_production_ready requires production_ready=true")
        if self.production_ready and not self.enterprise_production_ready:
            raise ValueError("production_ready requires enterprise_production_ready=true")
        if self.enterprise_production_ready and self.enterprise_production_status != "ready":
            raise ValueError(
                "enterprise_production_ready requires enterprise_production_status=ready"
            )
        if self.enterprise_production_status == "ready" and not self.enterprise_production_ready:
            raise ValueError(
                "enterprise_production_status=ready requires enterprise_production_ready=true"
            )
        return self


class DesktopReleaseReport(VersionedModel):
    gate_name: Literal["desktop_release_gate"] = "desktop_release_gate"
    generated_at: datetime
    passed: bool
    proof_level: Literal["active_local", "active_failed", "evidence_verified", "evidence_failed"]
    desktop_distribution_verified: bool
    clean_room_smoke_verified: bool
    embedded_slm_assets_verified: bool
    embedded_slm_offline_smoke_passed: bool
    ai_proposal_only_verified: bool
    policy_bundle_verified: bool
    no_source_path_dependency: bool
    no_external_api_required: bool
    runtime_dependency_profile_verified: bool
    domain_boundary_verified: bool
    evidence_package_verified: bool
    release_audit_honest: bool
    distribution_artifact_type: Literal[
        "portable_source_distribution",
        "portable_python_distribution",
        "standalone_executable",
        "unknown",
    ]
    production_ready: Literal[False] = False
    production_status: Literal["blocked"] = "blocked"
    local_infra_verified: Literal[False] = False
    external_customer_pc_verified: Literal[False] = False
    desktop_smb_ready: Literal[False] = False
    desktop_smb_status: Literal["blocked"] = "blocked"
    desktop_smb_blockers: list[Ref] = Field(
        default_factory=lambda: ["desktop_standalone_exe_or_installer_missing"]
    )
    enterprise_production_ready: Literal[False] = False
    enterprise_production_status: Literal["blocked"] = "blocked"
    enterprise_production_blockers: list[Ref] = Field(
        default_factory=lambda: ["enterprise_infra_not_verified"]
    )
    only_remaining_debt: Literal["large_gpu_llm_operational", "none", "multiple"]
    blockers: list[Ref] = Field(default_factory=list)
    warnings: list[Ref] = Field(default_factory=list)
    evidence: list[Ref] = Field(default_factory=list)

    @field_validator("generated_at")
    @classmethod
    def desktop_release_generated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="generated_at")

    @field_validator(
        "desktop_smb_blockers",
        "enterprise_production_blockers",
        "blockers",
        "warnings",
        "evidence",
    )
    @classmethod
    def desktop_release_lists_unique(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return _unique_non_empty(
            value,
            field_name=info.field_name or "desktop_release_list",
            allow_empty=True,
        )

    @model_validator(mode="after")
    def desktop_release_status_is_consistent(self) -> DesktopReleaseReport:
        if self.passed and self.blockers:
            raise ValueError("desktop release gate cannot pass with blockers")
        if self.passed and self.only_remaining_debt == "multiple":
            raise ValueError("passing desktop release gate cannot report multiple remaining debts")
        if self.passed and not all(
            (
                self.desktop_distribution_verified,
                self.clean_room_smoke_verified,
                self.embedded_slm_assets_verified,
                self.embedded_slm_offline_smoke_passed,
                self.ai_proposal_only_verified,
                self.policy_bundle_verified,
                self.no_source_path_dependency,
                self.no_external_api_required,
                self.runtime_dependency_profile_verified,
                self.domain_boundary_verified,
                self.evidence_package_verified,
                self.release_audit_honest,
            )
        ):
            raise ValueError("passing desktop release gate requires every local gate check")
        return self


class ReleaseEvidencePackage(VersionedModel):
    report_id: StrictId
    format: Literal["markdown"] = "markdown"
    content: str = Field(..., min_length=1, max_length=60000)
    generated_at: datetime

    @field_validator("report_id")
    @classmethod
    def evidence_package_report_id_has_prefix(cls, value: str) -> str:
        return _require_prefix(value, "report_id")

    @field_validator("generated_at")
    @classmethod
    def evidence_package_generated_at_is_tz_aware(cls, value: datetime) -> datetime:
        return _require_tz_aware(value, field_name="generated_at")


SCHEMA_MODELS: tuple[type[BaseModel], ...] = (
    EvidenceClaim,
    EvidenceRegistryRecord,
    TierClassificationRequest,
    TierClassificationResult,
    SemanticMetricDefinition,
    QualityValidationReport,
    LineageGraph,
    EvidenceTrustAssessment,
    WarrantDriftAssessment,
    CertificationChecklistItem,
    ExperimentCertificationRequest,
    ExperimentCertificationResult,
    WarrantToken,
    WarrantIssueRequest,
    WarrantVerificationResult,
    WarrantRevocationRequest,
    ActionTypeRegistration,
    ActionTypeRecord,
    DomainModeConfig,
    DomainModeChangeRequest,
    DomainModeResolution,
    ActionClassificationRequest,
    BlastClassificationResult,
    ActionManifest,
    AuthorizationRequest,
    AuthorizationDecision,
    AuditEvent,
    LedgerRecord,
    LedgerIntegrityReport,
    LedgerExport,
    LedgerCorrectionRequest,
    AuthorizationReplayRequest,
    AuthorizationReplayResult,
    ManualOverrideRequest,
    ManualOverrideResult,
    ProbePlan,
    ProbeRecommendationRequest,
    ProbeTemplateSpec,
    ProbeRecommendationResult,
    DecisionLease,
    ExecutionRequest,
    ExecutionResult,
    WacrMetric,
    ActionWarrantMapEntry,
    HighBlastRiskEntry,
    DeniedActionSummary,
    ProbeOpportunitySummary,
    ExpiringWarrantSummary,
    L2UsageSummary,
    GovernanceDashboardReport,
    DashboardExport,
    ToolDefinition,
    AgentToolCallRequest,
    AgentToolCallResult,
    KeyRotationRequest,
    KeyRotationResult,
    BackupSnapshot,
    BackupRestoreResult,
    PerformanceBenchmarkRequest,
    PerformanceBenchmarkResult,
    ChaosScenarioRequest,
    ChaosScenarioResult,
    SecurityAssessmentResult,
    PolicyReviewRequest,
    PolicyReviewResult,
    ProductionReadinessCriterion,
    ProductionReadinessReport,
    ProductionControlProof,
    ServiceIdentityProbeRequest,
    ServiceIdentityProbeResult,
    NetworkPolicyValidationResult,
    ProductionControlsStatus,
    PilotCaseResult,
    PilotRunResult,
    ReleaseAcceptanceCriterion,
    ReleaseGap,
    ReleaseCandidateReport,
    DesktopReleaseReport,
    ReleaseEvidencePackage,
)


def canonical_json(model: BaseModel) -> str:
    """Stable JSON representation used later for hashes and ledger replay."""

    return json.dumps(
        model.model_dump(mode="json", exclude_none=True),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _unique_non_empty(values: list[str], *, field_name: str, allow_empty: bool = False) -> list[str]:
    if not allow_empty and not values:
        raise ValueError(f"{field_name} must not be empty")
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        item = value.strip()
        if not item:
            raise ValueError(f"{field_name} contains empty value")
        if item not in seen:
            result.append(item)
            seen.add(item)
    return result


def _require_prefix(value: str, field_name: str) -> str:
    expected = _ID_PREFIXES[field_name]
    if not value.startswith(expected):
        raise ValueError(f"{field_name} must start with {expected!r}")
    return value


def _require_tz_aware(value: datetime, *, field_name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value.astimezone(UTC)
