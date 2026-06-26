from __future__ import annotations

import json
import secrets
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from nova_auth.adapters.persistence.desktop_sqlite import (
    acquire_desktop_sqlite_lock,
    run_desktop_sqlite_preflight,
)
from nova_auth.adapters.security.desktop_policy_bundle import install_desktop_policy_bundle
from nova_auth.adapters.security.desktop_policy_runtime import (
    run_desktop_policy_runtime_preflight,
)
from nova_auth.adapters.security.desktop_service_identity import (
    desktop_service_identity_status,
)
from nova_auth.adapters.signing.desktop_keystore import (
    DesktopKeystore,
    DesktopKeystoreKeyManagementAdapter,
    build_protector,
    find_secret_material_leaks,
    resolve_desktop_keystore_backend,
)
from nova_auth.application.dataset_trust_service import DatasetTrustService
from nova_auth.application.key_management import KEY_PURPOSE_WARRANT_SIGNING
from nova_auth.domain.enums import AuditEventType
from nova_auth.domain.models import Actor, AuditEvent
from nova_auth.interfaces.desktop_audit_export import (
    build_audit_export_zip,
    verify_audit_export,
)
from nova_auth.interfaces.runtime_paths import ensure_runtime_dirs, resolve_runtime_paths

_OPS_CSV = (
    "period,segment,region,cycle_time,on_time_delivery\n"
    "2026-05,S2,north,4.2,0.94\n2026-05,S2,east,3.9,0.97\n"
)


def run_desktop_self_check(
    *,
    data_dir: str | Path,
    bundle_root: str | Path,
    checked_at: datetime | None = None,
) -> dict[str, Any]:
    """Run the local Desktop/SMB controls against bundled resources, fail closed.

    Frozen-aware: every resource path is resolved from `bundle_root` (the PyInstaller
    `_MEIPASS` or the repo root) and passed explicitly, so the checks never rely on a repo
    layout or the process working directory. Used by the artifact `--preflight`, the
    clean-room smoke (39C), and the desktop SMB release gate (39D).
    """

    now = _utc(checked_at)
    root = Path(bundle_root)
    paths = resolve_runtime_paths(runtime_mode="desktop_local", data_dir=str(data_dir))
    ensure_runtime_dirs(paths)
    checks: list[dict[str, Any]] = []

    policies_src = root / "policies"
    opa_exe = root / "tools" / "opa" / "opa.exe"
    opa_pin = root / "tools" / "opa" / "opa_pin.json"

    # 1. Local policy runtime (bundled OPA when present, scoped in-process fallback otherwise).
    try:
        install_desktop_policy_bundle(
            source_dir=policies_src,
            bundle_dir=paths.policy_bundle_dir,
            opa_pin_path=opa_pin if opa_pin.is_file() else None,
        )
        policy = run_desktop_policy_runtime_preflight(
            paths.policy_bundle_dir,
            opa_exe_path=opa_exe if opa_exe.is_file() else None,
            opa_pin_path=opa_pin if opa_pin.is_file() else None,
            checked_at=now,
        )
        checks.append(
            {
                "check": "local_policy_runtime",
                "passed": policy.passed,
                "details": {
                    "runtime_mode": policy.runtime_mode,
                    "opa_policy_tests_verified": policy.opa_policy_tests_verified,
                    "desktop_smb_candidate": policy.desktop_smb_policy_runtime_candidate,
                },
            }
        )
    except Exception as exc:  # fail closed on any bundling/runtime error
        checks.append({"check": "local_policy_runtime", "passed": False, "details": {"error": _err(exc)}})

    # 2. SQLite durability preflight on an isolated self-check database.
    selfcheck_db = paths.local_state_dir / "self_check.sqlite3"
    lock = None
    try:
        lock = acquire_desktop_sqlite_lock(selfcheck_db, checked_at=now)
        sqlite = run_desktop_sqlite_preflight(selfcheck_db, lock=lock, checked_at=now)
        checks.append({"check": "desktop_sqlite", "passed": sqlite.passed, "details": {"reasons": list(sqlite.reasons)[:3]}})
    except Exception as exc:
        checks.append({"check": "desktop_sqlite", "passed": False, "details": {"error": _err(exc)}})
    finally:
        if lock is not None:
            lock.release()
        for residue in (selfcheck_db, selfcheck_db.with_name(selfcheck_db.name + ".lock")):
            try:
                residue.unlink(missing_ok=True)
            except OSError:
                pass

    # 3. Secure keystore (DPAPI on Windows): sign, reload, no plaintext leak.
    try:
        backend = resolve_desktop_keystore_backend()
        protector = build_protector(backend)
        ks_dir = paths.keystore_dir / "self_check"
        if (ks_dir / "keystore.json").exists():
            keystore = DesktopKeystore.load(ks_dir, protector)
        else:
            keystore = DesktopKeystore.create(ks_dir, protector, now=now)
        adapter = DesktopKeystoreKeyManagementAdapter(keystore)
        envelope = adapter.sign(
            key_purpose=KEY_PURPOSE_WARRANT_SIGNING,
            payload=b"self-check",
            context={"self_check": "1"},
            signed_at=now,
        )
        reloaded = DesktopKeystoreKeyManagementAdapter(DesktopKeystore.load(ks_dir, protector))
        verified = reloaded.verify(envelope=envelope, payload=b"self-check", context={"self_check": "1"}).accepted
        seed = keystore.private_seed(keystore.active_key_id)
        no_leak = find_secret_material_leaks([ks_dir], [seed]) == []
        checks.append(
            {
                "check": "secure_keystore",
                "passed": verified and (no_leak if keystore.os_bound else True),
                "details": {"backend": backend, "os_bound": keystore.os_bound, "no_plaintext_leak": no_leak},
            }
        )
    except Exception as exc:
        checks.append({"check": "secure_keystore", "passed": False, "details": {"error": _err(exc)}})

    # 4. Minimal dataset trust (synthetic, capped at L0).
    try:
        with tempfile.TemporaryDirectory(prefix="nova_self_ds_") as tmp:
            csv_path = Path(tmp) / "ops.csv"
            csv_path.write_text(_OPS_CSV, encoding="utf-8")
            service = DatasetTrustService()
            manifest = service.import_local_csv(
                dataset_id="ds_self_check",
                source_path=csv_path,
                domain="internal_bi_reporting_ops_sales",
                kpi_set="ops",
                synthetic=True,
                imported_at=now,
            )
            checks.append(
                {
                    "check": "dataset_trust",
                    "passed": manifest.validation_passed and manifest.max_authority_tier == "L0",
                    "details": {"max_authority_tier": manifest.max_authority_tier},
                }
            )
    except Exception as exc:
        checks.append({"check": "dataset_trust", "passed": False, "details": {"error": _err(exc)}})

    # 5. Audit export round-trip with independent verification.
    try:
        with tempfile.TemporaryDirectory(prefix="nova_self_audit_") as tmp:
            events = [
                AuditEvent(
                    schema_version="1.0",
                    event_id=f"evt_{uuid4().hex}",
                    event_type=AuditEventType.EXECUTION_ATTEMPTED,
                    aggregate_id=f"agg_{index}",
                    occurred_at=now + timedelta(seconds=index),
                    actor=Actor(type="service", id="self_check", roles=["platform"]),
                    payload_hash="sha256:" + "0" * 64,
                    metadata={"reasons": f"r{index}", "action_id": f"act_{index}"},
                )
                for index in range(3)
            ]
            from nova_auth.adapters.persistence.repositories import InMemoryLedger

            ledger = InMemoryLedger()
            for event in events:
                ledger.append(event)
            export = Path(tmp) / "audit.zip"
            build = build_audit_export_zip(ledger.records(), export, generated_at=now)
            verify = verify_audit_export(export)
            checks.append(
                {
                    "check": "audit_export",
                    "passed": verify["passed"] and build["secret_scan_passed"],
                    "details": {"event_count": verify["event_count"]},
                }
            )
    except Exception as exc:
        checks.append({"check": "audit_export", "passed": False, "details": {"error": _err(exc)}})

    # 6. Local service identity status (single-process honest report).
    identity = desktop_service_identity_status(required=False, secret_bootstrapped=False)
    checks.append(
        {
            "check": "local_service_identity_status",
            "passed": identity["status"] == "not_required_single_process",
            "details": {"status": identity["status"]},
        }
    )

    passed = all(bool(check["passed"]) for check in checks)
    return {
        "schema_version": "1.0",
        "self_check_type": "nova_auth_desktop_self_check",
        "passed": passed,
        "checked_at": now.isoformat(),
        "data_dir": str(paths.data_dir),
        "bundle_root": str(root),
        "checks": checks,
        "production_ready": False,
        "desktop_smb_ready": False,
        "enterprise_production_ready": False,
        "large_llm_endpoint": "external_not_bundled",
        "reasons": [
            "desktop_self_check_passed" if passed else "desktop_self_check_failed",
            "large_gpu_llm_runs_on_external_private_vllm_endpoint",
            "production_ready_requires_enterprise_proofs",
        ],
    }


def write_self_check_proof(report: dict[str, Any], output_path: str | Path) -> Path:
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


def _err(exc: Exception) -> str:
    return f"{exc.__class__.__name__}:{str(exc)[:160]}"


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("self check timestamp must be timezone-aware")
    return value.astimezone(UTC)


def _ephemeral_data_dir() -> str:
    return str(Path(tempfile.gettempdir()) / f"nova_auth_self_check_{secrets.token_hex(4)}")
