"""initial durable control-plane schema

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-06-09 00:00:00.000000
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def _json_payload() -> sa.TypeEngine[object]:
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "evidence_claims",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("claim_id", sa.String(length=96), nullable=False),
        sa.Column("status", sa.String(length=64), nullable=False),
        sa.Column("content_hash", sa.String(length=80), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
        sa.UniqueConstraint("claim_id"),
    )
    op.create_index("ix_evidence_claims_claim_id", "evidence_claims", ["claim_id"])
    op.create_index("ix_evidence_claims_status", "evidence_claims", ["status"])
    op.create_index("ix_evidence_claims_received_at", "evidence_claims", ["received_at"])

    op.create_table(
        "warrants",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("warrant_id", sa.String(length=96), nullable=False),
        sa.Column("claim_id", sa.String(length=96), nullable=False),
        sa.Column("tier", sa.String(length=16), nullable=False),
        sa.Column("issuer", sa.String(length=128), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
        sa.UniqueConstraint("warrant_id"),
    )
    op.create_index("ix_warrants_warrant_id", "warrants", ["warrant_id"])
    op.create_index("ix_warrants_claim_id", "warrants", ["claim_id"])
    op.create_index("ix_warrants_tier", "warrants", ["tier"])
    op.create_index("ix_warrants_issuer", "warrants", ["issuer"])
    op.create_index("ix_warrants_valid_until", "warrants", ["valid_until"])

    op.create_table(
        "warrant_revocations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("warrant_id", sa.String(length=96), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("warrant_id"),
    )
    op.create_index("ix_warrant_revocations_warrant_id", "warrant_revocations", ["warrant_id"])

    op.create_table(
        "action_types",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("action_type", sa.String(length=128), nullable=False),
        sa.Column("domain", sa.String(length=128), nullable=False),
        sa.Column("content_hash", sa.String(length=80), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
        sa.UniqueConstraint("action_type"),
    )
    op.create_index("ix_action_types_action_type", "action_types", ["action_type"])
    op.create_index("ix_action_types_domain", "action_types", ["domain"])

    op.create_table(
        "domain_mode_configs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("domain", sa.String(length=128), nullable=False),
        sa.Column("mode", sa.String(length=32), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
        sa.UniqueConstraint("domain"),
    )
    op.create_index("ix_domain_mode_configs_domain", "domain_mode_configs", ["domain"])

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("event_id", sa.String(length=96), nullable=False),
        sa.Column("event_type", sa.String(length=128), nullable=False),
        sa.Column("aggregate_id", sa.String(length=96), nullable=False),
        sa.Column("previous_event_hash", sa.String(length=80), nullable=True),
        sa.Column("event_hash", sa.String(length=80), nullable=False),
        sa.Column("redacted", sa.Boolean(), nullable=False),
        sa.Column("stored_payload_ref", sa.String(length=512), nullable=True),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
        sa.UniqueConstraint("sequence", name="audit_events_sequence_unique"),
        sa.UniqueConstraint("event_id", name="audit_events_event_id_unique"),
    )
    op.create_index("ix_audit_events_sequence", "audit_events", ["sequence"])
    op.create_index("ix_audit_events_event_id", "audit_events", ["event_id"])
    op.create_index("ix_audit_events_event_type", "audit_events", ["event_type"])
    op.create_index("ix_audit_events_aggregate_id", "audit_events", ["aggregate_id"])

    op.create_table(
        "ledger_payload_store",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("payload_ref", sa.String(length=512), nullable=False),
        sa.Column("payload_hash", sa.String(length=80), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
        sa.Column("stored_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("payload_ref"),
    )
    op.create_index("ix_ledger_payload_store_payload_ref", "ledger_payload_store", ["payload_ref"])

    op.create_table(
        "authorization_decisions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("decision_id", sa.String(length=96), nullable=False),
        sa.Column("action_id", sa.String(length=96), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
        sa.UniqueConstraint("decision_id"),
    )
    op.create_index("ix_authorization_decisions_decision_id", "authorization_decisions", ["decision_id"])
    op.create_index("ix_authorization_decisions_action_id", "authorization_decisions", ["action_id"])
    op.create_index("ix_authorization_decisions_decision", "authorization_decisions", ["decision"])
    op.create_index("ix_authorization_decisions_evaluated_at", "authorization_decisions", ["evaluated_at"])

    op.create_table(
        "decision_leases",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("lease_id", sa.String(length=96), nullable=False),
        sa.Column("decision_id", sa.String(length=96), nullable=False),
        sa.Column("action_id", sa.String(length=96), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
        sa.UniqueConstraint("lease_id"),
    )
    op.create_index("ix_decision_leases_lease_id", "decision_leases", ["lease_id"])
    op.create_index("ix_decision_leases_decision_id", "decision_leases", ["decision_id"])
    op.create_index("ix_decision_leases_action_id", "decision_leases", ["action_id"])

    op.create_table(
        "execution_results",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("execution_id", sa.String(length=96), nullable=False),
        sa.Column("action_id", sa.String(length=96), nullable=False),
        sa.Column("status", sa.String(length=64), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
        sa.UniqueConstraint("execution_id"),
    )
    op.create_index("ix_execution_results_execution_id", "execution_results", ["execution_id"])
    op.create_index("ix_execution_results_action_id", "execution_results", ["action_id"])
    op.create_index("ix_execution_results_status", "execution_results", ["status"])

    op.create_table(
        "probe_recommendations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_decision_id", sa.String(length=96), nullable=False),
        sa.Column("action_id", sa.String(length=96), nullable=False),
        sa.Column("status", sa.String(length=64), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
    )
    op.create_index("ix_probe_recommendations_source_decision_id", "probe_recommendations", ["source_decision_id"])
    op.create_index("ix_probe_recommendations_action_id", "probe_recommendations", ["action_id"])
    op.create_index("ix_probe_recommendations_status", "probe_recommendations", ["status"])

    op.create_table(
        "experiment_certifications",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("claim_id", sa.String(length=96), nullable=False),
        sa.Column("status", sa.String(length=64), nullable=False),
        sa.Column("certified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
    )
    op.create_index("ix_experiment_certifications_claim_id", "experiment_certifications", ["claim_id"])
    op.create_index("ix_experiment_certifications_status", "experiment_certifications", ["status"])

    op.create_table(
        "release_candidate_reports",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("report_id", sa.String(length=96), nullable=False),
        sa.Column("release_name", sa.String(length=128), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
        sa.UniqueConstraint("report_id"),
    )
    op.create_index("ix_release_candidate_reports_report_id", "release_candidate_reports", ["report_id"])

    op.create_table(
        "production_control_proofs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("control", sa.String(length=64), nullable=False),
        sa.Column("proof_level", sa.String(length=64), nullable=False),
        sa.Column("passed", sa.Boolean(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _json_payload(), nullable=False),
    )
    op.create_index("ix_production_control_proofs_control", "production_control_proofs", ["control"])
    op.create_index("ix_production_control_proofs_proof_level", "production_control_proofs", ["proof_level"])
    op.create_index("ix_production_control_proofs_passed", "production_control_proofs", ["passed"])

    op.create_table(
        "database_preflight_checks",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("check_id", sa.String(length=96), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("result", sa.Text(), nullable=False),
        sa.UniqueConstraint("check_id"),
    )


def downgrade() -> None:
    for table_name in (
        "database_preflight_checks",
        "production_control_proofs",
        "release_candidate_reports",
        "experiment_certifications",
        "probe_recommendations",
        "execution_results",
        "decision_leases",
        "authorization_decisions",
        "ledger_payload_store",
        "audit_events",
        "domain_mode_configs",
        "action_types",
        "warrant_revocations",
        "warrants",
        "evidence_claims",
    ):
        op.drop_table(table_name)
