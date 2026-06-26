from __future__ import annotations

import argparse
import gc
import importlib
import json
import os
import shutil
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from nova_auth.adapters.ai.embedded_slm import run_embedded_slm_smoke
from nova_auth.adapters.persistence.desktop_sqlite import run_desktop_sqlite_preflight
from nova_auth.adapters.security.desktop_policy_bundle import run_desktop_policy_bundle_preflight
from nova_auth.interfaces.desktop_bootstrap import bootstrap_desktop_runtime

_CLEARED_ENV = (
    "DATABASE_URL",
    "OPA_URL",
    "NOVA_AUTH_ENV",
    "NOVA_AUTH_SERVICE_NAME",
    "NOVA_AUTH_DOMAIN",
    "NOVA_AUTH_ENFORCEMENT_MODE",
    "NOVA_AUTH_CONFIG_FILE",
    "NOVA_AUTH_RUNTIME_MODE",
    "NOVA_AUTH_DEV_DATA_DIR",
    "NOVA_AUTH_PRODUCTION_DATA_DIR",
    "NOVA_AUTH_DESKTOP_DATA_DIR",
    "NOVA_AUTH_DESKTOP_SQLITE_PATH",
    "NOVA_AUTH_DESKTOP_POLICY_BUNDLE_DIR",
    "NOVA_AUTH_PERSISTENCE_BACKEND",
    "NOVA_AUTH_POLICY_ENGINE",
    "NOVA_AUTH_DB_AVAILABLE",
    "NOVA_AUTH_OPA_POLICY_TESTS_PASSED",
    "NOVA_AUTH_NETWORK_POLICY_ENFORCED",
    "NOVA_AUTH_REQUIRE_SERVICE_IDENTITY",
    "NOVA_AUTH_SERVICE_IDENTITY_SECRET",
    "NOVA_AUTH_AI_AUTHORIZATION_ENABLED",
    "NOVA_AUTH_LLM_BACKEND",
    "NOVA_AUTH_LLM_BASE_URL",
    "NOVA_AUTH_SLM_BACKEND",
    "NOVA_AUTH_SLM_MANIFEST_PATH",
)


@dataclass(frozen=True)
class DesktopPackageSmokeResult:
    smoke_passed: bool
    proof_level: str
    checked_at: datetime
    runtime_mode: str
    data_dir: str
    config_file: str
    sqlite_preflight_passed: bool
    policy_bundle_preflight_passed: bool
    embedded_slm_assets_verified: bool
    embedded_slm_runtime_verified: bool
    embedded_slm_smoke_passed: bool
    health_status: str
    health_checks: dict[str, str]
    production_ready: bool
    production_status: str
    artifacts_removed: bool
    keep_artifacts: bool
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "smoke_passed": self.smoke_passed,
            "proof_level": self.proof_level,
            "checked_at": self.checked_at.isoformat(),
            "runtime_mode": self.runtime_mode,
            "data_dir": self.data_dir,
            "config_file": self.config_file,
            "sqlite_preflight_passed": self.sqlite_preflight_passed,
            "policy_bundle_preflight_passed": self.policy_bundle_preflight_passed,
            "embedded_slm_assets_verified": self.embedded_slm_assets_verified,
            "embedded_slm_runtime_verified": self.embedded_slm_runtime_verified,
            "embedded_slm_smoke_passed": self.embedded_slm_smoke_passed,
            "health_status": self.health_status,
            "health_checks": self.health_checks,
            "production_ready": self.production_ready,
            "production_status": self.production_status,
            "artifacts_removed": self.artifacts_removed,
            "keep_artifacts": self.keep_artifacts,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
        }


def run_desktop_package_smoke(  # noqa: PLR0913
    *,
    data_dir: str | Path | None = None,
    keep_artifacts: bool = False,
    overwrite_config: bool = True,
    policy_source_dir: str | Path = "policies",
    install_policy_bundle: bool = True,
    slm_manifest_path: str | Path = "models/slm/manifest.json",
    checked_at: datetime | None = None,
) -> DesktopPackageSmokeResult:
    now = _utc(checked_at)
    root = _resolve_data_dir(data_dir)
    result = _execute_desktop_package_smoke(
        data_dir=root,
        keep_artifacts=keep_artifacts,
        overwrite_config=overwrite_config,
        policy_source_dir=policy_source_dir,
        install_policy_bundle=install_policy_bundle,
        slm_manifest_path=slm_manifest_path,
        checked_at=now,
    )
    removed, cleanup_reasons = _cleanup_data_dir(root, keep_artifacts=keep_artifacts)
    if cleanup_reasons:
        result = replace(result, reasons=(*result.reasons, *cleanup_reasons))
    return replace(result, artifacts_removed=removed)


def _execute_desktop_package_smoke(  # noqa: PLR0913, PLR0915
    *,
    data_dir: Path,
    keep_artifacts: bool,
    overwrite_config: bool,
    policy_source_dir: str | Path,
    install_policy_bundle: bool,
    slm_manifest_path: str | Path,
    checked_at: datetime,
) -> DesktopPackageSmokeResult:
    config_file = data_dir / "config" / "nova-auth.toml"
    reasons: list[str] = []
    evidence: list[str] = []
    health_checks: dict[str, str] = {}
    app = None
    try:
        bootstrap = bootstrap_desktop_runtime(
            data_dir=str(data_dir),
            overwrite_config=overwrite_config,
            policy_source_dir=str(policy_source_dir),
            install_policy_bundle=install_policy_bundle,
            slm_manifest_path=slm_manifest_path,
        )
        sqlite_preflight = run_desktop_sqlite_preflight(
            bootstrap.runtime_paths.sqlite_db_file,
            checked_at=checked_at,
        )
        policy_preflight = run_desktop_policy_bundle_preflight(
            bootstrap.runtime_paths.policy_bundle_dir,
            checked_at=checked_at,
        )
        reasons.extend(bootstrap.reasons)
        reasons.extend(sqlite_preflight.reasons)
        reasons.extend(policy_preflight.reasons)
        evidence.extend(sqlite_preflight.evidence)
        evidence.extend(policy_preflight.evidence)
        if not sqlite_preflight.passed or not policy_preflight.passed:
            return _result(
                checked_at=checked_at,
                data_dir=data_dir,
                config_file=bootstrap.config_file,
                keep_artifacts=keep_artifacts,
                smoke_passed=False,
                sqlite_preflight_passed=sqlite_preflight.passed,
                policy_bundle_preflight_passed=policy_preflight.passed,
                embedded_slm_assets_verified=False,
                embedded_slm_runtime_verified=False,
                embedded_slm_smoke_passed=False,
                health_status="not_run",
                health_checks={},
                production_ready=False,
                production_status="blocked",
                reasons=tuple(reasons),
                evidence=tuple(evidence),
            )

        reasons.append("desktop_bootstrap_embedded_slm_assets_verified")
        slm_smoke = run_embedded_slm_smoke(bootstrap.slm_manifest_path, checked_at=checked_at)
        reasons.extend(slm_smoke.reasons)
        evidence.extend(
            (
                f"embedded_slm_model:{slm_smoke.model_id}",
                f"embedded_slm_runtime:{slm_smoke.runtime}",
                f"embedded_slm_manifest:{slm_smoke.manifest_path}",
            )
        )
        if not slm_smoke.passed:
            return _result(
                checked_at=checked_at,
                data_dir=data_dir,
                config_file=bootstrap.config_file,
                keep_artifacts=keep_artifacts,
                smoke_passed=False,
                sqlite_preflight_passed=True,
                policy_bundle_preflight_passed=True,
                embedded_slm_assets_verified=slm_smoke.assets_verified,
                embedded_slm_runtime_verified=slm_smoke.active_runtime_verified,
                embedded_slm_smoke_passed=False,
                health_status="not_run",
                health_checks={},
                production_ready=False,
                production_status="blocked",
                reasons=tuple((*reasons, "desktop_smoke_embedded_slm_not_verified")),
                evidence=tuple(evidence),
            )

        with _desktop_smoke_environment(bootstrap.launcher_environment):
            app = _create_desktop_app()
            with TestClient(app) as client:
                health_response = client.get("/health")
            health_payload = health_response.json()
            health_status = str(health_payload.get("status", "missing"))
            raw_checks = health_payload.get("checks", {})
            health_checks = {
                str(key): str(value)
                for key, value in raw_checks.items()
                if isinstance(raw_checks, dict)
            }
            controls = app.state.production_controls_service.status(settings=app.state.settings)
            production_ready = _production_controls_ready(controls)
            production_status = "ready" if production_ready else "blocked"
            reasons.extend(controls.reasons)
            settings = app.state.settings

        if production_ready:
            reasons.append("desktop_smoke_unexpected_production_ready")
        else:
            reasons.append("desktop_smoke_production_controls_blocked_as_expected")
        if settings.slm_backend != "local_cpu":
            reasons.append("desktop_smoke_slm_backend_not_local_cpu")
        if settings.slm_manifest_path != str(bootstrap.slm_manifest_path):
            reasons.append("desktop_smoke_slm_manifest_path_mismatch")
        if settings.llm_backend != "disabled":
            reasons.append("desktop_smoke_llm_backend_not_disabled")
        if settings.ai_authorization_allowed:
            reasons.append("desktop_smoke_ai_authorization_unexpectedly_enabled")
        if health_status != "ok":
            reasons.append("desktop_smoke_health_not_ok")
        if health_checks.get("database") != "ok":
            reasons.append("desktop_smoke_database_health_not_ok")
        if health_checks.get("desktop_policy_bundle") != "ok":
            reasons.append("desktop_smoke_policy_bundle_health_not_ok")
        if health_checks.get("persistence_backend") != "desktop_sqlite":
            reasons.append("desktop_smoke_persistence_backend_not_desktop_sqlite")
        reasons.append("desktop_smoke_embedded_slm_verified")

        smoke_passed = (
            health_status == "ok"
            and not production_ready
            and health_checks.get("database") == "ok"
            and health_checks.get("desktop_policy_bundle") == "ok"
            and health_checks.get("persistence_backend") == "desktop_sqlite"
            and slm_smoke.passed
            and slm_smoke.production_ready is False
            and slm_smoke.warrant_issued is False
            and slm_smoke.authorization_decision is None
            and settings.slm_backend == "local_cpu"
            and settings.slm_manifest_path == str(bootstrap.slm_manifest_path)
            and settings.llm_backend == "disabled"
            and settings.ai_authorization_allowed is False
        )
        return _result(
            checked_at=checked_at,
            data_dir=data_dir,
            config_file=bootstrap.config_file,
            keep_artifacts=keep_artifacts,
            smoke_passed=smoke_passed,
            sqlite_preflight_passed=True,
            policy_bundle_preflight_passed=True,
            embedded_slm_assets_verified=slm_smoke.assets_verified,
            embedded_slm_runtime_verified=slm_smoke.active_runtime_verified,
            embedded_slm_smoke_passed=slm_smoke.passed,
            health_status=health_status,
            health_checks=health_checks,
            production_ready=production_ready,
            production_status=production_status,
            reasons=tuple(reasons),
            evidence=tuple(evidence),
        )
    except Exception as exc:  # noqa: BLE001
        return _result(
            checked_at=checked_at,
            data_dir=data_dir,
            config_file=config_file,
            keep_artifacts=keep_artifacts,
            smoke_passed=False,
            sqlite_preflight_passed=False,
            policy_bundle_preflight_passed=False,
            embedded_slm_assets_verified=False,
            embedded_slm_runtime_verified=False,
            embedded_slm_smoke_passed=False,
            health_status="not_run",
            health_checks=health_checks,
            production_ready=False,
            production_status="blocked",
            reasons=(
                *reasons,
                "desktop_smoke_failed_closed",
                f"desktop_smoke_exception:{exc.__class__.__name__}",
                f"desktop_smoke_exception_reason:{exc}",
            ),
            evidence=tuple(evidence),
        )
    finally:
        if app is not None:
            engine = getattr(app.state, "db_engine", None)
            if engine is not None:
                engine.dispose()
            sqlite_lock = getattr(app.state, "desktop_sqlite_lock", None)
            if sqlite_lock is not None:
                sqlite_lock.release()


def _result(  # noqa: PLR0913
    *,
    checked_at: datetime,
    data_dir: Path,
    config_file: Path,
    keep_artifacts: bool,
    smoke_passed: bool,
    sqlite_preflight_passed: bool,
    policy_bundle_preflight_passed: bool,
    embedded_slm_assets_verified: bool,
    embedded_slm_runtime_verified: bool,
    embedded_slm_smoke_passed: bool,
    health_status: str,
    health_checks: dict[str, str],
    production_ready: bool,
    production_status: str,
    reasons: tuple[str, ...],
    evidence: tuple[str, ...],
) -> DesktopPackageSmokeResult:
    return DesktopPackageSmokeResult(
        smoke_passed=smoke_passed,
        proof_level="active" if smoke_passed else "active_failed",
        checked_at=checked_at,
        runtime_mode="desktop_local",
        data_dir=str(data_dir),
        config_file=str(config_file),
        sqlite_preflight_passed=sqlite_preflight_passed,
        policy_bundle_preflight_passed=policy_bundle_preflight_passed,
        embedded_slm_assets_verified=embedded_slm_assets_verified,
        embedded_slm_runtime_verified=embedded_slm_runtime_verified,
        embedded_slm_smoke_passed=embedded_slm_smoke_passed,
        health_status=health_status,
        health_checks=health_checks,
        production_ready=production_ready,
        production_status=production_status,
        artifacts_removed=False,
        keep_artifacts=keep_artifacts,
        reasons=_dedupe(reasons),
        evidence=_dedupe(evidence),
    )


def _create_desktop_app() -> Any:
    module_name = "nova_auth.interfaces.http.main"
    already_loaded = module_name in sys.modules
    module = importlib.import_module(module_name)
    if already_loaded:
        return module.create_app()
    return module.app


def _production_controls_ready(controls: Any) -> bool:
    return bool(
        controls.production_persistence_configured
        and controls.opa_policy_tests_passed_or_binary_present
        and controls.service_identity_configured
        and controls.network_policy_valid
    )


@contextmanager
def _desktop_smoke_environment(values: dict[str, str]) -> Iterator[None]:
    previous = {key: os.environ.get(key) for key in _CLEARED_ENV}
    try:
        for key in _CLEARED_ENV:
            os.environ.pop(key, None)
        os.environ.update(values)
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _resolve_data_dir(data_dir: str | Path | None) -> Path:
    if data_dir is None:
        return Path(tempfile.mkdtemp(prefix="nova-auth-desktop-smoke-"))
    return Path(data_dir).expanduser()


def _cleanup_data_dir(data_dir: Path, *, keep_artifacts: bool) -> tuple[bool, tuple[str, ...]]:
    if keep_artifacts:
        return False, ("desktop_smoke_artifacts_kept",)
    if not data_dir.exists():
        return False, ()
    if not _path_is_inside_temp(data_dir):
        return False, ("desktop_smoke_artifacts_not_removed_outside_temp_guard",)
    for attempt in range(8):
        try:
            shutil.rmtree(data_dir)
            return True, ("desktop_smoke_artifacts_removed",)
        except PermissionError:
            if attempt == 7:
                raise
            gc.collect()
            time.sleep(0.25)
    return False, ("desktop_smoke_artifacts_cleanup_failed",)


def _path_is_inside_temp(path: Path) -> bool:
    try:
        return path.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())
    except OSError:
        return False


def _dedupe(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(item for item in values if item))


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("desktop smoke timestamp must be timezone-aware")
    return value.astimezone(UTC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run NOVA-AUTH desktop package smoke.")
    parser.add_argument("--data-dir", default=None, help="Desktop smoke data directory.")
    parser.add_argument(
        "--keep-artifacts",
        action="store_true",
        help="Keep the desktop smoke data directory for inspection.",
    )
    parser.add_argument(
        "--policy-source-dir",
        default="policies",
        help="Directory containing Rego and policy data files to bundle.",
    )
    parser.add_argument(
        "--skip-policy-install",
        action="store_true",
        help="Verify an existing policy bundle instead of installing one.",
    )
    parser.add_argument(
        "--no-overwrite-config",
        action="store_true",
        help="Do not rewrite an existing desktop config before the smoke.",
    )
    parser.add_argument(
        "--slm-manifest",
        default="models/slm/manifest.json",
        help="Embedded SLM manifest to verify during the desktop smoke.",
    )
    args = parser.parse_args(argv)
    result = run_desktop_package_smoke(
        data_dir=args.data_dir,
        keep_artifacts=args.keep_artifacts,
        overwrite_config=not args.no_overwrite_config,
        policy_source_dir=args.policy_source_dir,
        install_policy_bundle=not args.skip_policy_install,
        slm_manifest_path=args.slm_manifest,
    )
    print(json.dumps({"desktop_package_smoke": result.to_dict()}, sort_keys=True))
    return 0 if result.smoke_passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
