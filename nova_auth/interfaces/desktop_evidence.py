from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nova_auth.adapters.ai.preflight import run_ai_runtime_preflight
from nova_auth.domain.models import ChaosScenarioRequest, PerformanceBenchmarkRequest
from nova_auth.interfaces.desktop_packaging import build_desktop_packaging_manifest
from nova_auth.interfaces.desktop_smoke import DesktopPackageSmokeResult, run_desktop_package_smoke
from nova_auth.interfaces.http.main import create_app

REQUIRED_DESKTOP_EVIDENCE = (
    "docs/upgrade_evidence/desktop_runtime_strategy/README.md",
    "docs/upgrade_evidence/desktop_bootstrap_config_packaging/README.md",
    "docs/upgrade_evidence/desktop_durable_local_profile/README.md",
    "docs/upgrade_evidence/desktop_local_policy_runtime_bundle/README.md",
    "docs/upgrade_evidence/desktop_package_smoke/README.md",
    "docs/upgrade_evidence/local_ai_proposal_boundary/README.md",
)
PRODUCTION_BLOCKERS = (
    "postgres_proof_missing_or_invalid",
    "opa_policy_tests_proof_missing_or_invalid",
    "service_identity_proof_missing_or_invalid",
    "network_policy_proof_missing_or_invalid",
)
SENSITIVE_ENV_MARKERS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "API_KEY",
    "PRIVATE_KEY",
    "DATABASE_URL",
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_TOKEN_RE = re.compile(r"\b(?:sk|ghp|xox[baprs])-[A-Za-z0-9_\-]{16,}\b")


@dataclass(frozen=True)
class SecretScanResult:
    passed: bool
    scanned_files: int
    findings: tuple[dict[str, str], ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "scanned_files": self.scanned_files,
            "findings": list(self.findings),
        }


@dataclass(frozen=True)
class DesktopEvidencePackageResult:
    package_dir: str
    manifest_path: str
    summary_path: str
    desktop_runtime_prepared: bool
    production_ready: bool
    production_status: str
    production_blockers: int
    secret_scan_passed: bool
    evidence_refs: tuple[str, ...]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "package_dir": self.package_dir,
            "manifest_path": self.manifest_path,
            "summary_path": self.summary_path,
            "desktop_runtime_prepared": self.desktop_runtime_prepared,
            "production_ready": self.production_ready,
            "production_status": self.production_status,
            "production_blockers": self.production_blockers,
            "secret_scan_passed": self.secret_scan_passed,
            "evidence_refs": list(self.evidence_refs),
            "reasons": list(self.reasons),
        }


def build_desktop_evidence_package(  # noqa: PLR0913
    *,
    output_dir: str | Path,
    project_root: str | Path = ".",
    checked_at: datetime | None = None,
    required_evidence_paths: Sequence[str] = REQUIRED_DESKTOP_EVIDENCE,
    smoke_result: DesktopPackageSmokeResult | None = None,
    release_audit_summary: dict[str, Any] | None = None,
    hardening_summary: dict[str, Any] | None = None,
    ai_runtime_summary: dict[str, Any] | None = None,
) -> DesktopEvidencePackageResult:
    now = _utc(checked_at)
    root = Path(project_root).resolve()
    output = Path(output_dir)
    if output.exists() and output.is_file():
        raise RuntimeError(f"desktop evidence output path is a file: {output}")
    output.mkdir(parents=True, exist_ok=True)

    evidence_refs = _collect_required_evidence(root, required_evidence_paths)
    package_manifest = build_desktop_packaging_manifest(project_root=root).payload
    smoke = smoke_result or _run_smoke_for_package(now)
    if not smoke.smoke_passed:
        raise RuntimeError("desktop evidence package requires passing desktop smoke")

    with _clean_desktop_evidence_environment():
        app = create_app()
        try:
            release_summary = release_audit_summary or _collect_release_summary(app, now)
            hardening = hardening_summary or _collect_hardening_summary(app, now)
            controls = app.state.production_controls_service.status(settings=app.state.settings)
            ai_summary = ai_runtime_summary or run_ai_runtime_preflight(
                settings=app.state.settings,
                checked_at=now,
            ).to_dict()
        finally:
            engine = getattr(app.state, "db_engine", None)
            if engine is not None:
                engine.dispose()

    _assert_production_blocked(release_summary=release_summary, hardening_summary=hardening)
    controls_summary = controls.model_dump(mode="json", exclude_none=True)
    manifest = {
        "schema_version": "1.0",
        "package_type": "desktop_portability_evidence",
        "generated_at": now.isoformat(),
        "desktop_runtime_prepared": True,
        "production_ready": False,
        "production_status": str(release_summary["production_status"]),
        "production_blockers": int(release_summary["production_blockers"]),
        "required_evidence": evidence_refs,
        "packaging_manifest": package_manifest,
        "desktop_smoke": smoke.to_dict(),
        "ai_runtime_preflight": ai_summary,
        "release_audit": release_summary,
        "hardening": hardening,
        "production_controls": {
            "reasons": controls_summary["reasons"],
            "proof_levels": {
                "policy": controls_summary["policy_proof_level"],
                "database": controls_summary["database_proof_level"],
                "service_identity": controls_summary["service_identity_proof_level"],
                "network_policy": controls_summary["network_policy_proof_level"],
            },
            "blocked_controls": [
                reason for reason in controls_summary["reasons"] if reason in PRODUCTION_BLOCKERS
            ],
        },
        "reviewer_commands": [
            (
                "python scripts/run_desktop_package_smoke.py "
                "--data-dir %TEMP%\\nova-auth-desktop-smoke"
            ),
            "python scripts/run_ai_runtime_preflight.py",
            "python scripts/run_release_candidate_audit.py",
            "python scripts/run_hardening_assessment.py",
            "python scripts/run_policy_tests.py",
            "python scripts/run_database_preflight.py",
        ],
        "secret_scan": {"passed": False, "scanned_files": 0, "findings": []},
        "reasons": [
            "desktop_portability_evidence_built",
            "desktop_runtime_prepared",
            "production_readiness_not_claimed",
        ],
    }
    summary = _render_summary(manifest)
    manifest_path = output / "desktop_evidence_manifest.json"
    summary_path = output / "reviewer_summary.md"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    summary_path.write_text(summary, encoding="utf-8")
    secret_scan = _scan_output_for_secrets(output)
    manifest["secret_scan"] = secret_scan.to_dict()
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    final_secret_scan = _scan_output_for_secrets(output)
    if not final_secret_scan.passed:
        raise RuntimeError("desktop evidence package secret scan failed")

    return DesktopEvidencePackageResult(
        package_dir=str(output),
        manifest_path=str(manifest_path),
        summary_path=str(summary_path),
        desktop_runtime_prepared=True,
        production_ready=False,
        production_status=str(release_summary["production_status"]),
        production_blockers=int(release_summary["production_blockers"]),
        secret_scan_passed=True,
        evidence_refs=tuple(item["path"] for item in evidence_refs),
        reasons=tuple(manifest["reasons"]),
    )


def _collect_required_evidence(
    root: Path,
    required_evidence_paths: Sequence[str],
) -> list[dict[str, object]]:
    evidence: list[dict[str, object]] = []
    missing: list[str] = []
    for relative in required_evidence_paths:
        path = root / relative
        if not path.is_file():
            missing.append(relative)
            continue
        evidence.append(
            {
                "path": relative,
                "sha256": _sha256_file(path),
                "size_bytes": path.stat().st_size,
            }
        )
    if missing:
        raise RuntimeError("missing required desktop evidence files: " + ", ".join(missing))
    return evidence


def _run_smoke_for_package(now: datetime) -> DesktopPackageSmokeResult:
    smoke_dir = Path(tempfile.gettempdir()) / f"nova-auth-24g-smoke-{os.getpid()}"
    if smoke_dir.exists():
        shutil.rmtree(smoke_dir)
    return run_desktop_package_smoke(data_dir=smoke_dir, checked_at=now)


def _collect_release_summary(app: Any, now: datetime) -> dict[str, Any]:
    report = app.state.release_candidate_service.audit(generated_at=now)
    package = app.state.release_candidate_service.evidence_package(generated_at=now)
    return {
        "release_name": report.release_name,
        "report_id": report.report_id,
        "mvp_status": report.mvp_status,
        "production_status": report.production_status,
        "pilot_all_passed": report.pilot_all_passed,
        "security_assessment_passed": report.security_assessment_passed,
        "ledger_integrity_valid": report.ledger_integrity_valid,
        "replay_reproduced_count": report.replay_reproduced_count,
        "wacr_weighted_ratio": report.wacr_weighted_ratio,
        "production_blockers": report.production_blockers,
        "criteria_count": len(report.acceptance_criteria),
        "gap_count": len(report.gaps),
        "evidence_package_chars": len(package.content),
    }


def _collect_hardening_summary(app: Any, now: datetime) -> dict[str, Any]:
    service = app.state.hardening_service
    pilot = app.state.pilot_service.run(generated_at=now)
    security = service.run_security_assessment(assessed_at=now)
    chaos = service.run_chaos_scenario(
        ChaosScenarioRequest(schema_version="1.0", scenario="opa_restart", created_at=now),
        run_at=now,
    )
    benchmark = service.benchmark_authorization(
        PerformanceBenchmarkRequest(
            schema_version="1.0",
            samples=10,
            target_p95_ms=1000,
            target_p99_ms=1000,
        ),
        run_at=now,
    )
    readiness = service.production_readiness_report(generated_at=now)
    return {
        "pilot_all_passed": pilot.all_passed,
        "security_passed": security.passed,
        "chaos_opa_restart_passed": chaos.passed,
        "benchmark_passed": benchmark.passed,
        "benchmark_p95_ms": benchmark.p95_ms,
        "readiness_status": readiness.overall_status,
        "readiness_blockers": readiness.blockers,
        "readiness_warnings": readiness.warnings,
    }


def _assert_production_blocked(
    *,
    release_summary: dict[str, Any],
    hardening_summary: dict[str, Any],
) -> None:
    if release_summary.get("production_status") != "blocked":
        raise RuntimeError("desktop evidence package requires production_status=blocked")
    if int(release_summary.get("production_blockers") or 0) <= 0:
        raise RuntimeError("desktop evidence package requires explicit production blockers")
    if hardening_summary.get("readiness_status") == "pass":
        raise RuntimeError("desktop evidence package cannot record readiness_status=pass")
    if int(hardening_summary.get("readiness_blockers") or 0) <= 0:
        raise RuntimeError("desktop evidence package requires readiness blockers")


def _render_summary(manifest: dict[str, Any]) -> str:
    refs = "\n".join(
        f"- `{item['path']}` ({item['sha256']})"
        for item in manifest["required_evidence"]
    )
    commands = "\n".join(f"- `{command}`" for command in manifest["reviewer_commands"])
    blockers = "\n".join(
        f"- `{reason}`" for reason in manifest["production_controls"]["blocked_controls"]
    )
    return f"""# NOVA-AUTH Desktop Portability Evidence

Generated at: `{manifest["generated_at"]}`

Desktop runtime prepared: `{manifest["desktop_runtime_prepared"]}`
Production ready: `{manifest["production_ready"]}`
Production status: `{manifest["production_status"]}`
Production blockers: `{manifest["production_blockers"]}`

This package is desktop portability evidence. It is not production readiness
evidence.

## Evidence References

{refs}

## Reviewer Commands

{commands}

## Production Blockers

{blockers}
"""


def _scan_output_for_secrets(output: Path) -> SecretScanResult:
    findings: list[dict[str, str]] = []
    scanned = 0
    sensitive_values = _sensitive_env_values()
    for path in sorted(item for item in output.rglob("*") if item.is_file()):
        scanned += 1
        text = path.read_text(encoding="utf-8", errors="ignore")
        relative = path.relative_to(output).as_posix()
        if _PRIVATE_KEY_RE.search(text):
            findings.append({"file": relative, "kind": "private_key_marker"})
        if _TOKEN_RE.search(text):
            findings.append({"file": relative, "kind": "token_pattern"})
        for name, value_hash, value in sensitive_values:
            if value and value in text:
                findings.append(
                    {
                        "file": relative,
                        "kind": f"env_value:{name}",
                        "sha256": value_hash,
                    }
                )
    return SecretScanResult(
        passed=not findings,
        scanned_files=scanned,
        findings=tuple(findings),
    )


def _sensitive_env_values() -> tuple[tuple[str, str, str], ...]:
    values: list[tuple[str, str, str]] = []
    for name, value in os.environ.items():
        if not value or len(value) < 8:
            continue
        if any(marker in name.upper() for marker in SENSITIVE_ENV_MARKERS):
            values.append((name, _sha256_text(value), value))
    return tuple(values)


@contextmanager
def _clean_desktop_evidence_environment() -> Iterator[None]:
    keys = (
        "DATABASE_URL",
        "OPA_URL",
        "NOVA_AUTH_ENV",
        "NOVA_AUTH_SERVICE_NAME",
        "NOVA_AUTH_DOMAIN",
        "NOVA_AUTH_ENFORCEMENT_MODE",
        "NOVA_AUTH_CONFIG_FILE",
        "NOVA_AUTH_RUNTIME_MODE",
        "NOVA_AUTH_DESKTOP_DATA_DIR",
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
    previous = {key: os.environ.get(key) for key in keys}
    try:
        for key in keys:
            os.environ.pop(key, None)
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _sha256_text(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("desktop evidence timestamp must be timezone-aware")
    return value.astimezone(UTC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build NOVA-AUTH desktop evidence package.")
    parser.add_argument("--project-root", default=".", help="Repository root to inspect.")
    parser.add_argument(
        "--output",
        required=True,
        help="Output directory for the desktop evidence package.",
    )
    args = parser.parse_args(argv)
    result = build_desktop_evidence_package(
        project_root=args.project_root,
        output_dir=args.output,
    )
    print(json.dumps({"desktop_evidence_package": result.to_dict()}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
