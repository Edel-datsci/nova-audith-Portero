import hashlib
import gc
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

from nova_auth.adapters.persistence.database import build_engine
from nova_auth.adapters.persistence.orm_models import Base

DESKTOP_SQLITE_SCHEMA_VERSION = 1
DESKTOP_SQLITE_METADATA_TABLE = "desktop_sqlite_schema_metadata"
DESKTOP_SQLITE_SMOKE_TABLE = "desktop_sqlite_preflight_smoke"

REQUIRED_DESKTOP_TABLES = {
    *Base.metadata.tables.keys(),
    DESKTOP_SQLITE_METADATA_TABLE,
    DESKTOP_SQLITE_SMOKE_TABLE,
}

BACKUP_RESTORE_CRITICAL_TABLES = (
    "evidence_claims",
    "audit_events",
    "action_types",
    "domain_mode_configs",
)


@dataclass
class DesktopSQLiteFileLock:
    sqlite_path: Path
    lock_path: Path
    handle: int
    released: bool = False

    def release(self) -> None:
        if self.released:
            return
        os.close(self.handle)
        self.released = True
        try:
            self.lock_path.unlink()
        except FileNotFoundError:
            pass


@dataclass(frozen=True)
class DesktopSQLitePreflightResult:
    passed: bool
    proof_level: str
    checked_at: datetime
    db_backend: str
    sqlite_path: str
    schema_initialized: bool
    transaction_smoke_test: bool
    active_infra_verified: bool
    production_ready: bool
    desktop_smb_ready_candidate: bool
    desktop_smb_status: str
    sqlite_schema_version: int | None
    expected_schema_version: int
    quick_check_passed: bool
    journal_mode: str
    wal_enabled: bool
    foreign_keys_enabled: bool
    lock_acquired: bool
    rollback_verified: bool
    durable_reopen_verified: bool
    path_outside_repo: bool
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "proof_level": self.proof_level,
            "checked_at": self.checked_at.isoformat(),
            "db_backend": self.db_backend,
            "sqlite_path": self.sqlite_path,
            "schema_initialized": self.schema_initialized,
            "transaction_smoke_test": self.transaction_smoke_test,
            "active_infra_verified": self.active_infra_verified,
            "production_ready": self.production_ready,
            "desktop_smb_ready_candidate": self.desktop_smb_ready_candidate,
            "desktop_smb_status": self.desktop_smb_status,
            "sqlite_schema_version": self.sqlite_schema_version,
            "expected_schema_version": self.expected_schema_version,
            "quick_check_passed": self.quick_check_passed,
            "journal_mode": self.journal_mode,
            "wal_enabled": self.wal_enabled,
            "foreign_keys_enabled": self.foreign_keys_enabled,
            "lock_acquired": self.lock_acquired,
            "rollback_verified": self.rollback_verified,
            "durable_reopen_verified": self.durable_reopen_verified,
            "path_outside_repo": self.path_outside_repo,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True)
class DesktopSQLiteBackupRestoreResult:
    passed: bool
    proof_level: str
    checked_at: datetime
    source_sqlite_path: str
    backup_dir: str
    backup_manifest_path: str
    backup_sqlite_path: str
    restored_sqlite_path: str
    source_hash: str
    backup_hash: str
    restored_preflight_passed: bool
    critical_rows_restored: bool
    critical_table_counts: dict[str, int]
    source_critical_rows_hash: str
    restored_critical_rows_hash: str
    production_ready: bool
    desktop_smb_ready_candidate: bool
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()
    artifacts_removed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "proof_level": self.proof_level,
            "checked_at": self.checked_at.isoformat(),
            "source_sqlite_path": self.source_sqlite_path,
            "backup_dir": self.backup_dir,
            "backup_manifest_path": self.backup_manifest_path,
            "backup_sqlite_path": self.backup_sqlite_path,
            "restored_sqlite_path": self.restored_sqlite_path,
            "source_hash": self.source_hash,
            "backup_hash": self.backup_hash,
            "restored_preflight_passed": self.restored_preflight_passed,
            "critical_rows_restored": self.critical_rows_restored,
            "critical_table_counts": dict(self.critical_table_counts),
            "source_critical_rows_hash": self.source_critical_rows_hash,
            "restored_critical_rows_hash": self.restored_critical_rows_hash,
            "production_ready": self.production_ready,
            "desktop_smb_ready_candidate": self.desktop_smb_ready_candidate,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
            "artifacts_removed": self.artifacts_removed,
        }


def sqlite_url_for_path(sqlite_path: str | Path) -> str:
    path = Path(sqlite_path).expanduser()
    return "sqlite:///" + path.resolve().as_posix()


def build_desktop_sqlite_engine(sqlite_path: str | Path) -> Engine:
    return build_engine(sqlite_url_for_path(sqlite_path))


def acquire_desktop_sqlite_lock(
    sqlite_path: str | Path,
    *,
    checked_at: datetime | None = None,
) -> DesktopSQLiteFileLock:
    now = _utc(checked_at)
    path = Path(sqlite_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = _lock_path_for(path)
    payload = {
        "schema_version": "1.0",
        "sqlite_path": str(path),
        "pid": os.getpid(),
        "acquired_at": now.isoformat(),
    }
    try:
        handle = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError as exc:
        raise RuntimeError("desktop_sqlite_lock_already_held") from exc
    try:
        os.write(handle, (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"))
    except Exception:
        os.close(handle)
        try:
            lock_path.unlink()
        except FileNotFoundError:
            pass
        raise
    return DesktopSQLiteFileLock(sqlite_path=path, lock_path=lock_path, handle=handle)


def initialize_desktop_sqlite(engine: Engine, *, checked_at: datetime | None = None) -> None:
    now = _utc(checked_at)
    Base.metadata.create_all(engine)
    with engine.connect() as connection:
        connection.execute(text("pragma foreign_keys=on"))
        connection.execute(text("pragma journal_mode=WAL")).scalar_one()
        connection.execute(
            text(
                f"create table if not exists {DESKTOP_SQLITE_METADATA_TABLE} "
                "(id integer primary key check (id = 1), "
                "schema_version integer not null, "
                "created_at text not null, "
                "last_verified_at text not null)"
            )
        )
        connection.execute(
            text(
                f"create table if not exists {DESKTOP_SQLITE_SMOKE_TABLE} "
                "(check_id text primary key, checked_at text not null)"
            )
        )
        metadata = connection.execute(
            text(f"select schema_version from {DESKTOP_SQLITE_METADATA_TABLE} where id = 1")
        ).first()
        if metadata is None:
            connection.execute(
                text(
                    f"insert into {DESKTOP_SQLITE_METADATA_TABLE}"
                    "(id, schema_version, created_at, last_verified_at) "
                    "values (1, :schema_version, :created_at, :last_verified_at)"
                ),
                {
                    "schema_version": DESKTOP_SQLITE_SCHEMA_VERSION,
                    "created_at": now.isoformat(),
                    "last_verified_at": now.isoformat(),
                },
            )
        connection.commit()


def run_desktop_sqlite_preflight(
    sqlite_path: str | Path,
    *,
    checked_at: datetime | None = None,
    lock: DesktopSQLiteFileLock | None = None,
) -> DesktopSQLitePreflightResult:
    now = _utc(checked_at)
    raw_path = str(sqlite_path).strip()
    if not raw_path:
        return _failed(now=now, path=Path(""), reasons=("desktop_sqlite_path_required",))
    path = Path(raw_path).expanduser()
    path_outside_repo = not _path_is_inside(path, _project_root())
    if not path_outside_repo:
        return _failed(
            now=now,
            path=path,
            reasons=("desktop_sqlite_path_inside_repo",),
            path_outside_repo=False,
        )
    if path.exists() and path.is_dir():
        return _failed(now=now, path=path, reasons=("desktop_sqlite_path_is_directory",))

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return _failed(
            now=now,
            path=path,
            reasons=("desktop_sqlite_parent_unavailable", exc.__class__.__name__),
            path_outside_repo=path_outside_repo,
        )

    owned_lock: DesktopSQLiteFileLock | None = None
    active_lock = lock
    try:
        if active_lock is None:
            active_lock = acquire_desktop_sqlite_lock(path, checked_at=now)
            owned_lock = active_lock
    except RuntimeError as exc:
        return _failed(
            now=now,
            path=path,
            reasons=(str(exc),),
            path_outside_repo=path_outside_repo,
        )

    engine = build_desktop_sqlite_engine(path)
    sqlite_version = ""
    journal_mode = ""
    sqlite_schema_version: int | None = None
    try:
        if _database_file_has_content(path):
            observed_before_init = set(inspect(engine).get_table_names())
            if DESKTOP_SQLITE_METADATA_TABLE in observed_before_init:
                missing_before_init = sorted(REQUIRED_DESKTOP_TABLES - observed_before_init)
                if missing_before_init:
                    return _failed(
                        now=now,
                        path=path,
                        reasons=(
                            "desktop_sqlite_initialized_schema_missing_tables",
                            *missing_before_init,
                        ),
                        schema_initialized=True,
                        path_outside_repo=path_outside_repo,
                    )
            elif observed_before_init:
                return _failed(
                    now=now,
                    path=path,
                    reasons=("desktop_sqlite_schema_metadata_missing",),
                    schema_initialized=False,
                    path_outside_repo=path_outside_repo,
                )
        initialize_desktop_sqlite(engine, checked_at=now)
        observed_tables = set(inspect(engine).get_table_names())
        missing_tables = sorted(REQUIRED_DESKTOP_TABLES - observed_tables)
        if missing_tables:
            return _failed(
                now=now,
                path=path,
                reasons=("desktop_sqlite_schema_missing_tables", *missing_tables),
                schema_initialized=False,
                path_outside_repo=path_outside_repo,
                )
        column_mismatches = _schema_column_mismatches(engine)
        if column_mismatches:
            return _failed(
                now=now,
                path=path,
                reasons=("desktop_sqlite_schema_column_mismatch", *column_mismatches[:10]),
                schema_initialized=True,
                path_outside_repo=path_outside_repo,
                journal_mode=journal_mode,
            )
        with engine.connect() as connection:
            connection.execute(text("pragma foreign_keys=on"))
            sqlite_version = str(connection.execute(text("select sqlite_version()")).scalar_one())
            quick_check = str(connection.execute(text("pragma quick_check")).scalar_one())
            if quick_check.lower() != "ok":
                return _failed(
                    now=now,
                    path=path,
                    reasons=("desktop_sqlite_quick_check_failed", quick_check),
                    schema_initialized=True,
                    path_outside_repo=path_outside_repo,
                )
            foreign_key_rows = connection.execute(text("pragma foreign_key_check")).fetchall()
            if foreign_key_rows:
                return _failed(
                    now=now,
                    path=path,
                    reasons=("desktop_sqlite_foreign_key_check_failed",),
                    schema_initialized=True,
                    path_outside_repo=path_outside_repo,
                )
            journal_mode = str(connection.execute(text("pragma journal_mode")).scalar_one()).lower()
            if journal_mode != "wal":
                return _failed(
                    now=now,
                    path=path,
                    reasons=("desktop_sqlite_wal_not_enabled", journal_mode),
                    schema_initialized=True,
                    path_outside_repo=path_outside_repo,
                    journal_mode=journal_mode,
                )
            foreign_keys_enabled = int(connection.execute(text("pragma foreign_keys")).scalar_one())
            if foreign_keys_enabled != 1:
                return _failed(
                    now=now,
                    path=path,
                    reasons=("desktop_sqlite_foreign_keys_disabled",),
                    schema_initialized=True,
                    path_outside_repo=path_outside_repo,
                    journal_mode=journal_mode,
                )
            metadata = connection.execute(
                text(
                    f"select schema_version from {DESKTOP_SQLITE_METADATA_TABLE} "
                    "where id = 1"
                )
            ).first()
            if metadata is None:
                return _failed(
                    now=now,
                    path=path,
                    reasons=("desktop_sqlite_schema_metadata_missing",),
                    schema_initialized=True,
                    path_outside_repo=path_outside_repo,
                    journal_mode=journal_mode,
                )
            sqlite_schema_version = int(metadata[0])
            if sqlite_schema_version != DESKTOP_SQLITE_SCHEMA_VERSION:
                return _failed(
                    now=now,
                    path=path,
                    reasons=(
                        "desktop_sqlite_schema_version_mismatch",
                        f"expected:{DESKTOP_SQLITE_SCHEMA_VERSION}",
                        f"observed:{sqlite_schema_version}",
                    ),
                    schema_initialized=True,
                    sqlite_schema_version=sqlite_schema_version,
                    path_outside_repo=path_outside_repo,
                    journal_mode=journal_mode,
                )
            connection.rollback()
            transaction = connection.begin()
            smoke_id = f"dsk_{uuid4().hex}"
            try:
                connection.execute(
                    text(
                        f"insert into {DESKTOP_SQLITE_SMOKE_TABLE}(check_id, checked_at) "
                        "values (:check_id, :checked_at)"
                    ),
                    {"check_id": smoke_id, "checked_at": now.isoformat()},
                )
            finally:
                transaction.rollback()
            observed_smoke_rows = int(
                connection.execute(
                    text(
                        f"select count(*) from {DESKTOP_SQLITE_SMOKE_TABLE} "
                        "where check_id = :check_id"
                    ),
                    {"check_id": smoke_id},
                ).scalar_one()
            )
            if observed_smoke_rows != 0:
                return _failed(
                    now=now,
                    path=path,
                    reasons=("desktop_sqlite_rollback_smoke_persisted",),
                    schema_initialized=True,
                    transaction_smoke_test=False,
                    sqlite_schema_version=sqlite_schema_version,
                    path_outside_repo=path_outside_repo,
                    journal_mode=journal_mode,
                )
            durable_id = f"dsk_commit_{uuid4().hex}"
            connection.execute(
                text(
                    f"insert into {DESKTOP_SQLITE_SMOKE_TABLE}(check_id, checked_at) "
                    "values (:check_id, :checked_at)"
                ),
                {"check_id": durable_id, "checked_at": now.isoformat()},
            )
            connection.commit()
        with engine.connect() as reopened_connection:
            durable_rows = int(
                reopened_connection.execute(
                    text(
                        f"select count(*) from {DESKTOP_SQLITE_SMOKE_TABLE} "
                        "where check_id = :check_id"
                    ),
                    {"check_id": durable_id},
                ).scalar_one()
            )
            if durable_rows != 1:
                return _failed(
                    now=now,
                    path=path,
                    reasons=("desktop_sqlite_durable_reopen_smoke_failed",),
                    schema_initialized=True,
                    sqlite_schema_version=sqlite_schema_version,
                    path_outside_repo=path_outside_repo,
                    journal_mode=journal_mode,
                )
            reopened_connection.execute(
                text(f"delete from {DESKTOP_SQLITE_SMOKE_TABLE} where check_id = :check_id"),
                {"check_id": durable_id},
            )
            reopened_connection.execute(
                text(
                    f"update {DESKTOP_SQLITE_METADATA_TABLE} "
                    "set last_verified_at = :last_verified_at where id = 1"
                ),
                {"last_verified_at": now.isoformat()},
            )
            reopened_connection.commit()
    except Exception as exc:
        return _failed(
            now=now,
            path=path,
            reasons=("desktop_sqlite_preflight_failed", exc.__class__.__name__),
            path_outside_repo=path_outside_repo,
            journal_mode=journal_mode,
        )
    finally:
        engine.dispose()
        if owned_lock is not None:
            owned_lock.release()

    return DesktopSQLitePreflightResult(
        passed=True,
        proof_level="active_local",
        checked_at=now,
        db_backend="desktop_sqlite",
        sqlite_path=str(path),
        schema_initialized=True,
        transaction_smoke_test=True,
        active_infra_verified=True,
        production_ready=False,
        desktop_smb_ready_candidate=True,
        desktop_smb_status="candidate",
        sqlite_schema_version=sqlite_schema_version,
        expected_schema_version=DESKTOP_SQLITE_SCHEMA_VERSION,
        quick_check_passed=True,
        journal_mode=journal_mode,
        wal_enabled=True,
        foreign_keys_enabled=True,
        lock_acquired=True,
        rollback_verified=True,
        durable_reopen_verified=True,
        path_outside_repo=path_outside_repo,
        reasons=(
            "desktop_sqlite_active_preflight_passed",
            "desktop_sqlite_schema_metadata_verified",
            "desktop_sqlite_quick_check_passed",
            "desktop_sqlite_wal_enabled",
            "desktop_sqlite_transaction_rollback_verified",
            "desktop_sqlite_durable_reopen_verified",
            "desktop_sqlite_lock_guard_verified",
            "desktop_sqlite_not_enterprise_production_persistence",
        ),
        evidence=(
            f"sqlite_version:{sqlite_version}",
            f"schema_version:{sqlite_schema_version}",
            f"journal_mode:{journal_mode}",
            "quick_check:ok",
            "transaction_rollback_smoke_test_passed",
            "durable_reopen_smoke_test_passed",
            f"lock_file:{_lock_path_for(path)}",
        ),
    )


def run_desktop_sqlite_backup_restore_smoke(
    sqlite_path: str | Path | None = None,
    *,
    backup_dir: str | Path | None = None,
    restore_path: str | Path | None = None,
    checked_at: datetime | None = None,
    keep_artifacts: bool = False,
) -> DesktopSQLiteBackupRestoreResult:
    now = _utc(checked_at)
    temp_root = Path(tempfile.mkdtemp(prefix="nova-auth-desktop-sqlite-backup-"))
    source = Path(sqlite_path).expanduser() if sqlite_path else temp_root / "source.sqlite3"
    backup_root = Path(backup_dir).expanduser() if backup_dir else temp_root / "backup"
    restored = Path(restore_path).expanduser() if restore_path else temp_root / "restored.sqlite3"
    reasons: list[str] = []
    evidence: list[str] = []
    backup_manifest = backup_root / "manifest.json"
    backup_db = backup_root / "nova-auth.sqlite3"
    source_hash = ""
    backup_hash = ""
    restored_preflight_passed = False
    critical_rows_restored = False
    critical_table_counts: dict[str, int] = {}
    source_critical_rows_hash = ""
    restored_critical_rows_hash = ""
    source_existed_before = _database_file_has_content(source)
    sentinel_token = ""
    source_lock: DesktopSQLiteFileLock | None = None
    result: DesktopSQLiteBackupRestoreResult | None = None
    artifacts_removed = False
    cleanup_failed = False
    try:
        source_lock = acquire_desktop_sqlite_lock(source, checked_at=now)
        source_preflight = run_desktop_sqlite_preflight(source, checked_at=now, lock=source_lock)
        reasons.extend(source_preflight.reasons)
        evidence.extend(source_preflight.evidence)
        if not source_preflight.passed:
            result = _backup_result(
                now=now,
                source=source,
                backup_root=backup_root,
                backup_manifest=backup_manifest,
                backup_db=backup_db,
                restored=restored,
                source_hash=source_hash,
                backup_hash=backup_hash,
                restored_preflight_passed=False,
                critical_rows_restored=False,
                critical_table_counts=critical_table_counts,
                source_critical_rows_hash=source_critical_rows_hash,
                restored_critical_rows_hash=restored_critical_rows_hash,
                reasons=tuple([*reasons, "desktop_sqlite_backup_source_preflight_failed"]),
                evidence=tuple(evidence),
                artifacts_removed=False,
            )
        else:
            if not source_existed_before:
                sentinel_token = _seed_backup_restore_records(source, now)
                evidence.append("backup_restore_critical_rows_seeded")
            source_counts = _critical_table_counts(source)
            critical_table_counts = dict(source_counts)
            source_critical_rows_hash = _critical_table_fingerprint(source)
            backup_root.mkdir(parents=True, exist_ok=True)
            _sqlite_backup(source, backup_db)
            source_hash = _sha256_file(source)
            backup_hash = _sha256_file(backup_db)
            manifest = {
                "schema_version": "1.0",
                "backup_type": "desktop_sqlite",
                "created_at": now.isoformat(),
                "db_backend": "desktop_sqlite",
                "source_sqlite_path": str(source),
                "backup_sqlite_path": str(backup_db),
                "sqlite_schema_version": source_preflight.sqlite_schema_version,
                "critical_table_counts": source_counts,
                "critical_tables": list(BACKUP_RESTORE_CRITICAL_TABLES),
                "source_critical_rows_hash": source_critical_rows_hash,
                "sentinel_seeded": bool(sentinel_token),
                "sentinel_hash": _sha256_text(sentinel_token) if sentinel_token else "",
                "source_hash": source_hash,
                "backup_hash": backup_hash,
                "production_ready": False,
                "desktop_smb_ready_candidate": True,
            }
            backup_manifest.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            if _sha256_file(backup_db) != str(manifest["backup_hash"]):
                reasons.append("desktop_sqlite_backup_hash_mismatch")
            if restored.exists() and restored.is_dir():
                reasons.append("desktop_sqlite_restore_path_is_directory")
            else:
                restored.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(backup_db, restored)
                if _sha256_file(restored) != backup_hash:
                    reasons.append("desktop_sqlite_restore_hash_mismatch")
                restored_preflight = run_desktop_sqlite_preflight(restored, checked_at=now)
                restored_preflight_passed = restored_preflight.passed
                reasons.extend(restored_preflight.reasons)
                evidence.extend(restored_preflight.evidence)
                restored_counts = _critical_table_counts(restored) if restored_preflight_passed else {}
                restored_critical_rows_hash = (
                    _critical_table_fingerprint(restored) if restored_preflight_passed else ""
                )
                if sentinel_token:
                    critical_rows_restored = _backup_restore_records_present(
                        restored,
                        sentinel_token,
                    ) and restored_critical_rows_hash == source_critical_rows_hash
                else:
                    critical_rows_restored = all(
                        source_counts.get(table, 0) > 0
                        and restored_counts.get(table, 0) >= source_counts.get(table, 0)
                        for table in BACKUP_RESTORE_CRITICAL_TABLES
                    ) and restored_critical_rows_hash == source_critical_rows_hash
                if not critical_rows_restored:
                    reasons.append("desktop_sqlite_backup_restore_critical_rows_missing")
            if (
                restored_preflight_passed
                and critical_rows_restored
                and "desktop_sqlite_restore_hash_mismatch" not in reasons
            ):
                reasons.append("desktop_sqlite_backup_restore_smoke_passed")
            result = _backup_result(
                now=now,
                source=source,
                backup_root=backup_root,
                backup_manifest=backup_manifest,
                backup_db=backup_db,
                restored=restored,
                source_hash=source_hash,
                backup_hash=backup_hash,
                restored_preflight_passed=restored_preflight_passed,
                critical_rows_restored=critical_rows_restored,
                critical_table_counts=critical_table_counts,
                source_critical_rows_hash=source_critical_rows_hash,
                restored_critical_rows_hash=restored_critical_rows_hash,
                reasons=tuple(dict.fromkeys(reasons)),
                evidence=tuple(dict.fromkeys([*evidence, f"backup_manifest:{backup_manifest}"])),
                artifacts_removed=False,
            )
    finally:
        if source_lock is not None:
            source_lock.release()
        if not keep_artifacts and temp_root.exists():
            artifacts_removed = _remove_tree_with_retries(temp_root)
            cleanup_failed = not artifacts_removed
    if result is None:
        result = _backup_result(
            now=now,
            source=source,
            backup_root=backup_root,
            backup_manifest=backup_manifest,
            backup_db=backup_db,
            restored=restored,
            source_hash=source_hash,
            backup_hash=backup_hash,
            restored_preflight_passed=False,
            critical_rows_restored=critical_rows_restored,
            critical_table_counts=critical_table_counts,
            source_critical_rows_hash=source_critical_rows_hash,
            restored_critical_rows_hash=restored_critical_rows_hash,
            reasons=tuple(dict.fromkeys([*reasons, "desktop_sqlite_backup_restore_failed_closed"])),
            evidence=tuple(dict.fromkeys(evidence)),
            artifacts_removed=artifacts_removed,
        )
    if artifacts_removed:
        result = replace(result, artifacts_removed=True)
    elif cleanup_failed:
        result = replace(
            result,
            reasons=(
                *result.reasons,
                "desktop_sqlite_backup_restore_artifacts_not_removed",
            ),
        )
    return result


def _backup_result(
    *,
    now: datetime,
    source: Path,
    backup_root: Path,
    backup_manifest: Path,
    backup_db: Path,
    restored: Path,
    source_hash: str,
    backup_hash: str,
    restored_preflight_passed: bool,
    critical_rows_restored: bool,
    critical_table_counts: dict[str, int],
    source_critical_rows_hash: str,
    restored_critical_rows_hash: str,
    reasons: tuple[str, ...],
    evidence: tuple[str, ...],
    artifacts_removed: bool,
) -> DesktopSQLiteBackupRestoreResult:
    passed = (
        restored_preflight_passed
        and critical_rows_restored
        and source_hash.startswith("sha256:")
        and backup_hash.startswith("sha256:")
        and source_critical_rows_hash.startswith("sha256:")
        and restored_critical_rows_hash == source_critical_rows_hash
        and "desktop_sqlite_restore_path_is_directory" not in reasons
        and "desktop_sqlite_backup_hash_mismatch" not in reasons
        and "desktop_sqlite_restore_hash_mismatch" not in reasons
    )
    return DesktopSQLiteBackupRestoreResult(
        passed=passed,
        proof_level="active_local" if passed else "active_failed",
        checked_at=now,
        source_sqlite_path=str(source),
        backup_dir=str(backup_root),
        backup_manifest_path=str(backup_manifest),
        backup_sqlite_path=str(backup_db),
        restored_sqlite_path=str(restored),
        source_hash=source_hash,
        backup_hash=backup_hash,
        restored_preflight_passed=restored_preflight_passed,
        critical_rows_restored=critical_rows_restored,
        critical_table_counts=dict(critical_table_counts),
        source_critical_rows_hash=source_critical_rows_hash,
        restored_critical_rows_hash=restored_critical_rows_hash,
        production_ready=False,
        desktop_smb_ready_candidate=passed,
        reasons=reasons,
        evidence=evidence,
        artifacts_removed=artifacts_removed,
    )


def _failed(
    *,
    now: datetime,
    path: Path,
    reasons: tuple[str, ...],
    schema_initialized: bool = False,
    transaction_smoke_test: bool = False,
    sqlite_schema_version: int | None = None,
    path_outside_repo: bool = True,
    journal_mode: str = "",
) -> DesktopSQLitePreflightResult:
    return DesktopSQLitePreflightResult(
        passed=False,
        proof_level="active_failed",
        checked_at=now,
        db_backend="desktop_sqlite",
        sqlite_path=str(path),
        schema_initialized=schema_initialized,
        transaction_smoke_test=transaction_smoke_test,
        active_infra_verified=False,
        production_ready=False,
        desktop_smb_ready_candidate=False,
        desktop_smb_status="blocked",
        sqlite_schema_version=sqlite_schema_version,
        expected_schema_version=DESKTOP_SQLITE_SCHEMA_VERSION,
        quick_check_passed=False,
        journal_mode=journal_mode,
        wal_enabled=journal_mode == "wal",
        foreign_keys_enabled=False,
        lock_acquired=False,
        rollback_verified=False,
        durable_reopen_verified=False,
        path_outside_repo=path_outside_repo,
        reasons=reasons,
    )


def _sqlite_backup(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(source)) as source_connection:
        with sqlite3.connect(str(destination)) as destination_connection:
            source_connection.backup(destination_connection)


def _seed_backup_restore_records(source: Path, now: datetime) -> str:
    token = uuid4().hex
    checked_at = now.isoformat()
    claim_id = f"clm_backup_restore_{token}"
    action_type = f"desktop.backup_restore.{token}"
    domain = f"desktop_backup_restore_{token}"
    event_id = f"evt_backup_restore_{token}"
    evidence_payload = {
        "schema_version": "1.0",
        "claim_id": claim_id,
        "synthetic": True,
        "purpose": "desktop_sqlite_backup_restore_smoke",
    }
    action_payload = {
        "schema_version": "1.0",
        "action_type": action_type,
        "domain": domain,
        "synthetic": True,
    }
    mode_payload = {
        "schema_version": "1.0",
        "domain": domain,
        "mode": "deny",
        "synthetic": True,
    }
    event_payload = {
        "schema_version": "1.0",
        "event_id": event_id,
        "aggregate_id": claim_id,
        "synthetic": True,
        "purpose": "desktop_sqlite_backup_restore_smoke",
    }
    with sqlite3.connect(str(source)) as connection:
        sequence = int(
            connection.execute("select coalesce(max(sequence), 0) + 1 from audit_events").fetchone()[
                0
            ]
        )
        connection.execute(
            "insert into evidence_claims"
            "(claim_id, status, content_hash, received_at, payload) "
            "values (?, ?, ?, ?, ?)",
            (
                claim_id,
                "accepted",
                _sha256_json(evidence_payload),
                checked_at,
                json.dumps(evidence_payload, sort_keys=True),
            ),
        )
        connection.execute(
            "insert into action_types"
            "(action_type, domain, content_hash, registered_at, payload) "
            "values (?, ?, ?, ?, ?)",
            (
                action_type,
                domain,
                _sha256_json(action_payload),
                checked_at,
                json.dumps(action_payload, sort_keys=True),
            ),
        )
        connection.execute(
            "insert into domain_mode_configs(domain, mode, version, updated_at, payload) "
            "values (?, ?, ?, ?, ?)",
            (domain, "deny", 1, checked_at, json.dumps(mode_payload, sort_keys=True)),
        )
        event_hash = _sha256_json(event_payload)
        connection.execute(
            "insert into audit_events"
            "(sequence, event_id, event_type, aggregate_id, previous_event_hash, event_hash, "
            "redacted, stored_payload_ref, recorded_at, payload) "
            "values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                sequence,
                event_id,
                "DESKTOP_SQLITE_BACKUP_RESTORE_SMOKE",
                claim_id,
                None,
                event_hash,
                0,
                None,
                checked_at,
                json.dumps(event_payload, sort_keys=True),
            ),
        )
        connection.commit()
    return token


def _backup_restore_records_present(restored: Path, token: str) -> bool:
    claim_id = f"clm_backup_restore_{token}"
    action_type = f"desktop.backup_restore.{token}"
    domain = f"desktop_backup_restore_{token}"
    event_id = f"evt_backup_restore_{token}"
    with sqlite3.connect(str(restored)) as connection:
        checks = (
            (
                "select count(*) from evidence_claims where claim_id = ?",
                (claim_id,),
            ),
            (
                "select count(*) from action_types where action_type = ? and domain = ?",
                (action_type, domain),
            ),
            (
                "select count(*) from domain_mode_configs where domain = ? and mode = 'deny'",
                (domain,),
            ),
            (
                "select count(*) from audit_events where event_id = ? and aggregate_id = ?",
                (event_id, claim_id),
            ),
        )
        return all(int(connection.execute(sql, params).fetchone()[0]) == 1 for sql, params in checks)


def _critical_table_counts(source: Path) -> dict[str, int]:
    with sqlite3.connect(str(source)) as connection:
        return {
            table: int(connection.execute(f"select count(*) from {table}").fetchone()[0])
            for table in BACKUP_RESTORE_CRITICAL_TABLES
        }


def _critical_table_fingerprint(source: Path) -> str:
    payload: dict[str, list[dict[str, Any]]] = {}
    with sqlite3.connect(str(source)) as connection:
        connection.row_factory = sqlite3.Row
        for table in BACKUP_RESTORE_CRITICAL_TABLES:
            rows = connection.execute(f"select * from {table} order by id").fetchall()
            payload[table] = [{key: row[key] for key in row.keys()} for row in rows]
    return _sha256_text(json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str))


def _remove_tree_with_retries(path: Path) -> bool:
    for attempt in range(8):
        try:
            shutil.rmtree(path)
            return not path.exists()
        except PermissionError:
            if attempt == 7:
                return False
            gc.collect()
            time.sleep(0.25)
        except FileNotFoundError:
            return True
        except OSError:
            if attempt == 7:
                return False
            gc.collect()
            time.sleep(0.25)
    return not path.exists()


def _lock_path_for(path: Path) -> Path:
    return path.with_name(path.name + ".lock")


def _path_is_inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    except OSError:
        return False
    return True


def _project_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _schema_column_mismatches(engine: Engine) -> list[str]:
    inspector = inspect(engine)
    mismatches: list[str] = []
    for table_name, table in Base.metadata.tables.items():
        if table_name not in REQUIRED_DESKTOP_TABLES:
            continue
        reflected_columns = inspector.get_columns(table_name)
        actual_columns = {column["name"] for column in reflected_columns}
        actual_by_name = {column["name"]: column for column in reflected_columns}
        expected_columns = set(table.columns.keys())
        missing = sorted(expected_columns - actual_columns)
        if missing:
            mismatches.append(f"{table_name}:missing_columns:{','.join(missing)}")
            continue
        primary_key_mismatches = []
        nullable_mismatches = []
        for column in table.columns:
            actual = actual_by_name[column.name]
            if column.primary_key and not actual.get("primary_key"):
                primary_key_mismatches.append(column.name)
            if not column.nullable and not column.primary_key and actual.get("nullable"):
                nullable_mismatches.append(column.name)
        if primary_key_mismatches:
            mismatches.append(
                f"{table_name}:primary_key_mismatch:{','.join(primary_key_mismatches)}"
            )
        if nullable_mismatches:
            mismatches.append(f"{table_name}:nullable_mismatch:{','.join(nullable_mismatches)}")
    return mismatches


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _sha256_json(payload: dict[str, Any]) -> str:
    return _sha256_text(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def _sha256_text(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _database_file_has_content(path: Path) -> bool:
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("desktop sqlite preflight timestamp must be timezone-aware")
    return value.astimezone(UTC)
