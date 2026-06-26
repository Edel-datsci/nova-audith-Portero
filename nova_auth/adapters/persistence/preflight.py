from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import text

from nova_auth.adapters.persistence.database import build_engine


@dataclass(frozen=True)
class DatabasePreflightResult:
    passed: bool
    proof_level: str
    checked_at: datetime
    db_backend: str
    migration_head: str | None
    migration_current: str | None
    transaction_smoke_test: bool
    active_infra_verified: bool
    blocked_by_missing_infra: bool
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "proof_level": self.proof_level,
            "checked_at": self.checked_at.isoformat(),
            "db_backend": self.db_backend,
            "migration_head": self.migration_head,
            "migration_current": self.migration_current,
            "transaction_smoke_test": self.transaction_smoke_test,
            "active_infra_verified": self.active_infra_verified,
            "blocked_by_missing_infra": self.blocked_by_missing_infra,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
        }


def run_database_preflight(
    database_url: str,
    *,
    checked_at: datetime | None = None,
    connect_timeout_seconds: int = 5,
    statement_timeout_ms: int = 5000,
) -> DatabasePreflightResult:
    now = _utc(checked_at)
    if not database_url.startswith(("postgresql://", "postgresql+psycopg://")):
        return _failed(
            now=now,
            reasons=("database_url_must_be_postgresql",),
            blocked_by_missing_infra=True,
        )

    try:
        migration_head = _migration_head()
    except RuntimeError as exc:
        return _failed(
            now=now,
            reasons=(str(exc),),
            blocked_by_missing_infra=True,
        )
    engine = build_engine(
        database_url,
        connect_timeout_seconds=connect_timeout_seconds,
        statement_timeout_ms=statement_timeout_ms,
    )
    try:
        with engine.connect() as connection:
            from alembic.migration import MigrationContext

            database_name = connection.execute(text("select current_database()")).scalar_one()
            migration_current = MigrationContext.configure(connection).get_current_revision()
            connection.rollback()
            if migration_current != migration_head:
                return DatabasePreflightResult(
                    passed=False,
                    proof_level="active_failed",
                    checked_at=now,
                    db_backend="postgres",
                    migration_head=migration_head,
                    migration_current=migration_current,
                    transaction_smoke_test=False,
                    active_infra_verified=False,
                    blocked_by_missing_infra=False,
                    reasons=("database_migration_not_at_head",),
                    evidence=(f"database:{database_name}",),
                )

            transaction = connection.begin()
            smoke_id = f"dbp_{uuid4().hex}"
            try:
                connection.execute(
                    text(
                        "create temporary table nova_auth_preflight_smoke "
                        "(check_id text primary key, checked_at timestamptz not null) on commit drop"
                    )
                )
                connection.execute(
                    text(
                        "insert into nova_auth_preflight_smoke(check_id, checked_at) "
                        "values (:check_id, now())"
                    ),
                    {"check_id": smoke_id},
                )
            finally:
                transaction.rollback()
    except Exception as exc:
        return _failed(
            now=now,
            reasons=("postgres_active_preflight_failed", exc.__class__.__name__),
            blocked_by_missing_infra=True,
            migration_head=migration_head,
        )
    finally:
        engine.dispose()

    return DatabasePreflightResult(
        passed=True,
        proof_level="active",
        checked_at=now,
        db_backend="postgres",
        migration_head=migration_head,
        migration_current=migration_head,
        transaction_smoke_test=True,
        active_infra_verified=True,
        blocked_by_missing_infra=False,
        reasons=("postgres_active_preflight_passed", "database_migration_at_head"),
        evidence=("postgres_connection_active", "alembic_head_verified", "transaction_rollback_smoke_test_passed"),
    )


def _migration_head() -> str | None:
    try:
        from alembic.config import Config
        from alembic.script import ScriptDirectory
    except ImportError as exc:
        raise RuntimeError("alembic_unavailable_for_active_db_probe") from exc
    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parent / "migrations"))
    script = ScriptDirectory.from_config(cfg)
    return script.get_current_head()


def _failed(
    *,
    now: datetime,
    reasons: tuple[str, ...],
    blocked_by_missing_infra: bool,
    migration_head: str | None = None,
) -> DatabasePreflightResult:
    return DatabasePreflightResult(
        passed=False,
        proof_level="active_failed",
        checked_at=now,
        db_backend="postgres",
        migration_head=migration_head,
        migration_current=None,
        transaction_smoke_test=False,
        active_infra_verified=False,
        blocked_by_missing_infra=blocked_by_missing_infra,
        reasons=reasons,
    )


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("database preflight timestamp must be timezone-aware")
    return value.astimezone(UTC)
