-- Postgres persistence contract. The running tests use the in-memory adapter;
-- this schema fixes the target shape for the later SQLAlchemy/Alembic implementation.

CREATE TABLE IF NOT EXISTS evidence_claims (
    claim_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    artifact_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
    claim_payload JSONB NOT NULL,
    status_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    tier_ceiling TEXT NULL,
    classification_payload JSONB NULL,
    received_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    artifact_hash TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL REFERENCES evidence_claims(claim_id),
    artifact_ref TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    actor_payload JSONB NOT NULL,
    payload_ref TEXT NULL,
    payload_hash TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

-- Warrant registry and revocation list.
CREATE TABLE IF NOT EXISTS warrants (
    warrant_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL,
    tier TEXT NOT NULL,
    issuer TEXT NOT NULL,
    reviewer TEXT,
    token JSONB NOT NULL,
    signature TEXT NOT NULL,
    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    synthetic_evidence BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_warrants_claim_id ON warrants(claim_id);
CREATE INDEX IF NOT EXISTS idx_warrants_valid_until ON warrants(valid_until);

CREATE TABLE IF NOT EXISTS warrant_revocations (
    warrant_id TEXT PRIMARY KEY REFERENCES warrants(warrant_id),
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_by TEXT NOT NULL,
    reason TEXT NOT NULL
);

-- Action registry and blast classification contracts.
CREATE TABLE IF NOT EXISTS action_type_records (
    action_type TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    executor TEXT NOT NULL,
    owner TEXT NOT NULL,
    registration_payload JSONB NOT NULL,
    content_hash TEXT NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS action_classification_events (
    action_id TEXT PRIMARY KEY,
    action_type TEXT NOT NULL,
    action_class TEXT NOT NULL,
    blast_radius TEXT NOT NULL,
    required_tier TEXT NOT NULL,
    classification_payload JSONB NOT NULL,
    classified_at TIMESTAMPTZ NOT NULL
);


-- PDP authorization decision replay contract.
CREATE TABLE IF NOT EXISTS authorization_decisions (
    decision_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    obligations JSONB NOT NULL DEFAULT '[]'::jsonb,
    degraded_action_payload JSONB NULL,
    policy_bundle_id TEXT NOT NULL,
    policy_commit_sha TEXT NULL,
    policy_input_hash TEXT NOT NULL,
    policy_result_hash TEXT NOT NULL,
    decision_payload JSONB NOT NULL,
    evaluated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_authorization_decisions_action_id ON authorization_decisions(action_id);
CREATE INDEX IF NOT EXISTS idx_authorization_decisions_policy_bundle_id ON authorization_decisions(policy_bundle_id);

-- PEP SDK / mock executor runtime envelopes.
CREATE TABLE IF NOT EXISTS decision_leases (
  lease_id TEXT PRIMARY KEY,
  decision_id TEXT NOT NULL,
  action_id TEXT NOT NULL,
  decision TEXT NOT NULL,
  action_hash TEXT NOT NULL,
  warrant_id TEXT,
  policy_result_hash TEXT,
  issued_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  decision_token_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS execution_results (
  execution_id TEXT PRIMARY KEY,
  action_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  status TEXT NOT NULL,
  decision_id TEXT,
  lease_id TEXT,
  reasons JSONB NOT NULL,
  obligations JSONB NOT NULL,
  output JSONB NOT NULL,
  probe_plan JSONB,
  executed_action JSONB,
  executed_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_execution_results_idempotency_executed
  ON execution_results (idempotency_key)
  WHERE status IN ('executed', 'degraded_executed');

-- Domain-level enforcement mode rollout control.
CREATE TABLE IF NOT EXISTS domain_mode_configs (
  domain TEXT PRIMARY KEY,
  mode TEXT NOT NULL CHECK (mode IN ('observe', 'warn', 'deny')),
  version INTEGER NOT NULL CHECK (version >= 1),
  updated_by JSONB NOT NULL,
  reason TEXT NOT NULL,
  approval_ticket TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  max_cache_ttl_seconds INTEGER NOT NULL DEFAULT 300,
  hard_deny_action_classes JSONB NOT NULL DEFAULT '["A5"]'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_domain_mode_configs_mode ON domain_mode_configs(mode);

-- Verifiable append-only ledger records and audit replay support.
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS sequence INTEGER;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS previous_event_hash TEXT;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS event_hash TEXT;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS redacted BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS recorded_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS ux_audit_events_sequence ON audit_events(sequence);
CREATE INDEX IF NOT EXISTS idx_audit_events_event_type ON audit_events(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_events_aggregate_id ON audit_events(aggregate_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_event_hash ON audit_events(event_hash);

CREATE TABLE IF NOT EXISTS ledger_payload_refs (
  payload_ref TEXT PRIMARY KEY,
  event_id TEXT NOT NULL REFERENCES audit_events(event_id),
  payload_hash TEXT NOT NULL,
  payload_bytes INTEGER NOT NULL,
  stored_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ledger_integrity_checks (
  check_id TEXT PRIMARY KEY,
  valid BOOLEAN NOT NULL,
  event_count INTEGER NOT NULL,
  max_sequence_issued INTEGER NOT NULL,
  last_event_hash TEXT,
  failures JSONB NOT NULL DEFAULT '[]'::jsonb,
  verified_at TIMESTAMPTZ NOT NULL
);

-- Dashboard is read-only over audit_events + warrants.
-- Suggested materialized view for production deployments:
--   governance_authorization_facts(decision_id, action_id, action_type, domain,
--   action_class, decision, automated, warrant_id, warrant_tier, warrant_valid_until,
--   action_value, value_status, registered_action_type, evaluated_at)
-- The MVP computes this from append-only ledger metadata to avoid a second source of truth.

-- Agent Tool Gateway contract
CREATE TABLE IF NOT EXISTS tool_definitions (
  tool_name TEXT PRIMARY KEY,
  action_type TEXT NOT NULL,
  domain TEXT NOT NULL,
  mutating BOOLEAN NOT NULL,
  requires_warrant BOOLEAN NOT NULL,
  sandbox_only BOOLEAN NOT NULL,
  http_tool BOOLEAN NOT NULL DEFAULT FALSE,
  required_args JSONB NOT NULL DEFAULT '[]'::jsonb,
  allowed_hosts JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agent_tool_calls (
  tool_call_id TEXT PRIMARY KEY,
  tool_name TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  action_id TEXT,
  execution_id TEXT,
  status TEXT NOT NULL,
  reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL
);

-- Probe Engine v0 contract.
CREATE TABLE IF NOT EXISTS probe_recommendations (
  recommendation_id TEXT PRIMARY KEY,
  source_decision_id TEXT NOT NULL,
  action_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('recommended', 'blocked')),
  reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  selected_template_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  mathematical_optimality_claimed BOOLEAN NOT NULL DEFAULT FALSE,
  recommendation_payload JSONB NOT NULL,
  generated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_probe_recommendations_decision ON probe_recommendations(source_decision_id);
CREATE INDEX IF NOT EXISTS idx_probe_recommendations_action ON probe_recommendations(action_id);
CREATE INDEX IF NOT EXISTS idx_probe_recommendations_status ON probe_recommendations(status);

CREATE TABLE IF NOT EXISTS probe_plans (
  probe_id TEXT PRIMARY KEY,
  source_decision_id TEXT NOT NULL,
  action_id TEXT NOT NULL,
  probe_type TEXT NOT NULL,
  objective TEXT NOT NULL,
  scope JSONB NOT NULL,
  duration_days INTEGER NOT NULL CHECK (duration_days >= 1),
  max_population_pct DOUBLE PRECISION,
  max_budget DOUBLE PRECISION,
  requirements JSONB NOT NULL DEFAULT '[]'::jsonb,
  block_reason TEXT,
  plan_payload JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_probe_plans_decision ON probe_plans(source_decision_id);
CREATE INDEX IF NOT EXISTS idx_probe_plans_action ON probe_plans(action_id);
CREATE INDEX IF NOT EXISTS idx_probe_plans_type ON probe_plans(probe_type);

-- Semantic layer, data quality, and lineage trust contracts.
ALTER TABLE evidence_claims ADD COLUMN IF NOT EXISTS trust_assessment_payload JSONB;
ALTER TABLE warrants ADD COLUMN IF NOT EXISTS semantic_manifest_hashes JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE warrants ADD COLUMN IF NOT EXISTS quality_report_hashes JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE warrants ADD COLUMN IF NOT EXISTS lineage_event_hashes JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS semantic_metric_definitions (
  metric_ref TEXT PRIMARY KEY,
  metric_name TEXT NOT NULL,
  version TEXT NOT NULL,
  owner TEXT NOT NULL,
  dimensions JSONB NOT NULL DEFAULT '[]'::jsonb,
  manifest_hash TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS quality_validation_reports (
  quality_ref TEXT PRIMARY KEY,
  artifact_ref TEXT,
  status TEXT NOT NULL CHECK (status IN ('passed', 'failed', 'stale')),
  report_hash TEXT NOT NULL,
  generated_at TIMESTAMPTZ NOT NULL,
  valid_until TIMESTAMPTZ,
  signature_valid BOOLEAN NOT NULL DEFAULT TRUE,
  expectation_suite TEXT,
  metric_refs JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE IF NOT EXISTS lineage_graphs (
  lineage_ref TEXT PRIMARY KEY,
  artifact_refs JSONB NOT NULL,
  upstream_refs JSONB NOT NULL,
  job_name TEXT NOT NULL,
  run_id TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  complete BOOLEAN NOT NULL,
  emitted_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_trust_assessments (
  claim_id TEXT PRIMARY KEY,
  semantic_refs_valid BOOLEAN NOT NULL,
  quality_refs_valid BOOLEAN NOT NULL,
  lineage_refs_valid BOOLEAN NOT NULL,
  semantic_manifest_hashes JSONB NOT NULL DEFAULT '{}'::jsonb,
  quality_report_hashes JSONB NOT NULL DEFAULT '{}'::jsonb,
  lineage_event_hashes JSONB NOT NULL DEFAULT '{}'::jsonb,
  tier_ceiling TEXT,
  reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  assessed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS warrant_drift_assessments (
  assessment_id TEXT PRIMARY KEY,
  warrant_id TEXT NOT NULL,
  claim_id TEXT NOT NULL,
  review_required BOOLEAN NOT NULL,
  semantic_drift_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  quality_drift_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  lineage_drift_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  assessed_at TIMESTAMPTZ NOT NULL
);

-- L3/L4 certification module contracts.
ALTER TABLE evidence_claims ADD COLUMN IF NOT EXISTS certification_payload JSONB;

CREATE TABLE IF NOT EXISTS experiment_certifications (
  claim_id TEXT PRIMARY KEY,
  requested_tier TEXT NOT NULL CHECK (requested_tier IN ('L3', 'L4')),
  candidate_tier TEXT NOT NULL CHECK (candidate_tier IN ('L0', 'L1', 'L2', 'L3', 'L4')),
  certified BOOLEAN NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('certified', 'rejected', 'scope_narrowed', 'review_required')),
  effective_scope JSONB NOT NULL,
  scope_narrowed BOOLEAN NOT NULL DEFAULT FALSE,
  missing_requirements JSONB NOT NULL DEFAULT '[]'::jsonb,
  reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  checklist JSONB NOT NULL DEFAULT '[]'::jsonb,
  lower_confidence_bound DOUBLE PRECISION,
  business_lcb_threshold DOUBLE PRECISION NOT NULL DEFAULT 0,
  srm_passed BOOLEAN NOT NULL,
  multiplicity_controlled BOOLEAN NOT NULL,
  instrumentation_audited BOOLEAN NOT NULL,
  independent_review_passed BOOLEAN NOT NULL,
  legal_compliance_passed BOOLEAN NOT NULL,
  model_risk_review_passed BOOLEAN NOT NULL,
  audit_documentation_present BOOLEAN NOT NULL,
  seldonian_safety_adapter_status TEXT NOT NULL CHECK (seldonian_safety_adapter_status IN ('passed', 'failed', 'not_evaluated')),
  certification_payload JSONB NOT NULL,
  certified_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_experiment_certifications_status ON experiment_certifications(status);
CREATE INDEX IF NOT EXISTS idx_experiment_certifications_tier ON experiment_certifications(candidate_tier);
CREATE INDEX IF NOT EXISTS idx_experiment_certifications_certified ON experiment_certifications(certified);

-- Pilot run audit projection. The source of truth remains audit_events;
-- this table is optional for storing reproducible pilot summaries in persistent deployments.
CREATE TABLE IF NOT EXISTS pilot_e2e_runs (
    run_id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    generated_at TIMESTAMPTZ NOT NULL,
    all_passed BOOLEAN NOT NULL,
    ledger_event_count INTEGER NOT NULL,
    ledger_integrity_valid BOOLEAN NOT NULL,
    executed_count INTEGER NOT NULL,
    replay_reproduced_count INTEGER NOT NULL,
    wacr_weighted_ratio DOUBLE PRECISION,
    result_payload JSONB NOT NULL
);

-- Hardening projections. The source of truth remains audit_events.
CREATE TABLE IF NOT EXISTS hardening_key_rotations (
  rotation_id TEXT PRIMARY KEY,
  old_key_id TEXT,
  new_key_id TEXT NOT NULL,
  active_key_id TEXT NOT NULL,
  retired_key_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  accepted BOOLEAN NOT NULL,
  reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  rotated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS hardening_backup_snapshots (
  backup_id TEXT PRIMARY KEY,
  snapshot_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  evidence_record_count INTEGER NOT NULL,
  warrant_count INTEGER NOT NULL,
  action_type_count INTEGER NOT NULL,
  domain_mode_count INTEGER NOT NULL,
  ledger_event_count INTEGER NOT NULL,
  snapshot_payload JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS hardening_security_assessments (
  assessment_id TEXT PRIMARY KEY,
  passed BOOLEAN NOT NULL,
  replay_attack_blocked BOOLEAN NOT NULL,
  privilege_escalation_blocked BOOLEAN NOT NULL,
  policy_bundle_tamper_detected BOOLEAN NOT NULL,
  event_tamper_detected BOOLEAN NOT NULL,
  high_qps_denial_stable BOOLEAN NOT NULL,
  action_flood_caps_enforced BOOLEAN NOT NULL,
  low_tier_laundering_blocked BOOLEAN NOT NULL,
  reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  assessed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS hardening_readiness_reports (
  report_id TEXT PRIMARY KEY,
  overall_status TEXT NOT NULL CHECK (overall_status IN ('pass', 'fail', 'conditional')),
  blockers INTEGER NOT NULL,
  warnings INTEGER NOT NULL,
  criteria JSONB NOT NULL,
  generated_at TIMESTAMPTZ NOT NULL
);

-- Release-candidate audit projection. The source of truth remains audit_events.
CREATE TABLE IF NOT EXISTS release_candidate_reports (
  report_id TEXT PRIMARY KEY,
  release_name TEXT NOT NULL,
  mvp_status TEXT NOT NULL CHECK (mvp_status IN ('accepted', 'rejected')),
  production_status TEXT NOT NULL CHECK (production_status IN ('blocked', 'conditional', 'ready')),
  generated_at TIMESTAMPTZ NOT NULL,
  pilot_all_passed BOOLEAN NOT NULL,
  security_assessment_passed BOOLEAN NOT NULL,
  ledger_integrity_valid BOOLEAN NOT NULL,
  replay_reproduced_count INTEGER NOT NULL,
  wacr_weighted_ratio DOUBLE PRECISION,
  production_readiness_status TEXT NOT NULL CHECK (production_readiness_status IN ('pass', 'fail', 'conditional')),
  production_blockers INTEGER NOT NULL,
  acceptance_criteria JSONB NOT NULL DEFAULT '[]'::jsonb,
  gaps JSONB NOT NULL DEFAULT '[]'::jsonb,
  evidence_package_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  summary JSONB NOT NULL DEFAULT '[]'::jsonb
);
