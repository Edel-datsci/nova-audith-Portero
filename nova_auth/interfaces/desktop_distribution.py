from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from nova_auth.adapters.ai.embedded_slm_manifest import verify_embedded_slm_assets
from nova_auth.interfaces.desktop_packaging import build_desktop_packaging_manifest

DIST_NAME = "nova-auth-desktop"
DIST_MANIFEST = "manifest.json"
DIST_CHECKSUMS = "checksums.sha256"

COPY_DIRS = (
    "nova_auth",
    "policies",
    "configs",
    "docs/schemas",
    "models/slm",
)
COPY_FILES = (
    "alembic.ini",
    "pyproject.toml",
)
COPY_SCRIPT_FILES = (
    "scripts/desktop_bootstrap.py",
    "scripts/run_desktop_package_smoke.py",
    "scripts/run_embedded_slm_smoke.py",
    "scripts/verify_desktop_distribution.py",
)
ALLOWED_SCRIPT_FILES = frozenset(COPY_SCRIPT_FILES)
REQUIRED_DIST_FILES = (
    "manifest.json",
    "checksums.sha256",
    "FIRST_RUN.md",
    "bootstrap.cmd",
    "smoke.cmd",
    "run-api.cmd",
    "verify.cmd",
    "nova_auth/__init__.py",
    "scripts/desktop_bootstrap.py",
    "scripts/run_desktop_package_smoke.py",
    "scripts/run_embedded_slm_smoke.py",
    "scripts/verify_desktop_distribution.py",
    "policies/nova_auth.rego",
    "policies/nova_auth_test.rego",
    "alembic.ini",
    "models/slm/manifest.json",
    "models/slm/LICENSE.txt",
    "models/slm/weights/qwen2.5-0.5b-instruct-q4_k_m.gguf",
    "evidence/production_evidence_summary.json",
)
EXCLUDED_DIR_NAMES = {
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".hypothesis",
    ".cache",
}
TEXT_SCAN_SUFFIXES = {".cmd", ".json", ".md", ".py", ".toml", ".ini", ".yaml", ".yml", ".rego"}
ENV_KEYS_TO_CLEAR_FOR_SMOKE = (
    "DATABASE_URL",
    "OPA_URL",
    "NOVA_AUTH_ALLOWED_SERVICE_IDS",
    "NOVA_AUTH_CONFIG_FILE",
    "NOVA_AUTH_DATA_QUALITY_BACKEND",
    "NOVA_AUTH_DATABASE_PROOF_PATH",
    "NOVA_AUTH_DBT_MANIFEST_PATH",
    "NOVA_AUTH_DBT_SEMANTIC_MANIFEST_PATH",
    "NOVA_AUTH_DESKTOP_POLICY_BUNDLE_DIR",
    "NOVA_AUTH_RUNTIME_MODE",
    "NOVA_AUTH_DESKTOP_DATA_DIR",
    "NOVA_AUTH_DESKTOP_SQLITE_PATH",
    "NOVA_AUTH_DEV_DATA_DIR",
    "NOVA_AUTH_DOMAIN",
    "NOVA_AUTH_ENFORCEMENT_MODE",
    "NOVA_AUTH_ENV",
    "NOVA_AUTH_GX_ROOT",
    "NOVA_AUTH_LINEAGE_BACKEND",
    "NOVA_AUTH_SLM_MANIFEST_PATH",
    "NOVA_AUTH_AI_AUTHORIZATION_ENABLED",
    "NOVA_AUTH_LLM_BACKEND",
    "NOVA_AUTH_LLM_BASE_URL",
    "NOVA_AUTH_NETWORK_POLICY_ENFORCED",
    "NOVA_AUTH_NETWORK_POLICY_PROOF_PATH",
    "NOVA_AUTH_OBSERVABILITY_BACKEND",
    "NOVA_AUTH_OBSERVABILITY_EXPORT_DIR",
    "NOVA_AUTH_OPENLINEAGE_EVENTS_PATH",
    "NOVA_AUTH_OPA_POLICY_TESTS_PASSED",
    "NOVA_AUTH_OTLP_ENDPOINT",
    "NOVA_AUTH_PERSISTENCE_BACKEND",
    "NOVA_AUTH_POLICY_ENGINE",
    "NOVA_AUTH_POLICY_TEST_PROOF_PATH",
    "NOVA_AUTH_PRODUCTION_DATA_DIR",
    "NOVA_AUTH_REQUIRE_SERVICE_IDENTITY",
    "NOVA_AUTH_SEMANTIC_BACKEND",
    "NOVA_AUTH_SERVICE_IDENTITY_MAX_SKEW_SECONDS",
    "NOVA_AUTH_SERVICE_IDENTITY_MODE",
    "NOVA_AUTH_SERVICE_IDENTITY_PROOF_PATH",
    "NOVA_AUTH_SERVICE_IDENTITY_SECRET",
    "NOVA_AUTH_SERVICE_NAME",
    "NOVA_AUTH_SIEM_PROOF_PATH",
    "NOVA_AUTH_SLM_BACKEND",
    "NOVA_AUTH_SPIFFE_ALLOWED_IDS",
    "NOVA_AUTH_TRUSTED_CI_PUBLIC_KEY_PATH",
    "NOVA_AUTH_TRUSTED_IDENTITY_PROXY_HEADER",
    "NOVA_AUTH_TRUSTED_IDENTITY_PROXY_VALUE",
    "NOVA_AUTH_WORKLOAD_IDENTITY_HEADER",
)
ABSOLUTE_PATH_MARKERS = (
    "/mnt/",
    "/home/",
    "/Users/",
    "/tmp/",
    "/var/",
)


@dataclass(frozen=True)
class DesktopDistributionResult:
    passed: bool
    proof_level: str
    checked_at: datetime
    dist_dir: str
    manifest_path: str
    checksums_path: str
    file_count: int
    checksums_verified: bool
    manifest_verified: bool
    no_repo_path_dependency: bool
    runtime_import_verified: bool
    embedded_slm_assets_verified: bool
    smoke_passed: bool
    production_ready: bool
    desktop_release_ready: bool
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "proof_level": self.proof_level,
            "checked_at": self.checked_at.isoformat(),
            "dist_dir": self.dist_dir,
            "manifest_path": self.manifest_path,
            "checksums_path": self.checksums_path,
            "file_count": self.file_count,
            "checksums_verified": self.checksums_verified,
            "manifest_verified": self.manifest_verified,
            "no_repo_path_dependency": self.no_repo_path_dependency,
            "runtime_import_verified": self.runtime_import_verified,
            "embedded_slm_assets_verified": self.embedded_slm_assets_verified,
            "smoke_passed": self.smoke_passed,
            "production_ready": self.production_ready,
            "desktop_release_ready": self.desktop_release_ready,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
        }


def build_desktop_distribution(
    *,
    project_root: str | Path = ".",
    dist_dir: str | Path = Path("dist") / DIST_NAME,
    checked_at: datetime | None = None,
    run_smoke: bool = False,
    evidence_summary: dict[str, Any] | None = None,
) -> DesktopDistributionResult:
    now = _utc(checked_at)
    root = Path(project_root).resolve()
    dist = Path(dist_dir).resolve()
    _prepare_dist_dir(dist)

    desktop_manifest = build_desktop_packaging_manifest(project_root=root).payload
    _copy_payload(root, dist)
    _write_entrypoints(dist)
    _write_first_run(root, dist)
    _write_evidence_summary(root, dist, evidence_summary=evidence_summary)

    files = _collect_dist_files(dist, exclude={DIST_MANIFEST, DIST_CHECKSUMS})
    manifest_payload = _distribution_manifest(
        generated_at=now,
        desktop_packaging_manifest=desktop_manifest,
        files=files,
    )
    manifest_path = dist / DIST_MANIFEST
    manifest_path.write_text(
        json.dumps(manifest_payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _write_checksums(dist)

    return verify_desktop_distribution(
        dist_dir=dist,
        checked_at=now,
        forbidden_path_markers=(str(root),),
        run_smoke=run_smoke,
    )


def verify_desktop_distribution(  # noqa: PLR0912, PLR0915
    *,
    dist_dir: str | Path,
    checked_at: datetime | None = None,
    forbidden_path_markers: tuple[str, ...] = (),
    run_smoke: bool = False,
) -> DesktopDistributionResult:
    now = _utc(checked_at)
    dist = Path(dist_dir).resolve()
    manifest_path = dist / DIST_MANIFEST
    checksums_path = dist / DIST_CHECKSUMS
    reasons: list[str] = []
    evidence: list[str] = []
    manifest = _read_json(manifest_path)
    manifest_verified = False
    checksums_verified = False
    no_repo_path_dependency = False
    runtime_import_verified = False
    embedded_slm_assets_verified = False
    smoke_passed = False

    if not dist.is_dir():
        reasons.append("desktop_distribution_missing")
    if not manifest_path.is_file():
        reasons.append("desktop_distribution_manifest_missing")
    if not checksums_path.is_file():
        reasons.append("desktop_distribution_checksums_missing")

    if manifest:
        manifest_verified = _verify_manifest_contract(manifest, reasons)
        manifest_verified = _verify_manifest_files_match_dist(dist, manifest, reasons) and manifest_verified
        manifest_verified = _verify_script_allowlist(dist, reasons) and manifest_verified
        manifest_verified = _verify_packaging_assets_match_dist(dist, manifest, reasons) and manifest_verified
    required_files_ok = _verify_required_files(dist, reasons)
    checksums_verified = _verify_checksums(dist, reasons) if checksums_path.is_file() else False
    no_repo_path_dependency = _verify_no_path_leakage(
        dist,
        forbidden_path_markers=forbidden_path_markers,
        reasons=reasons,
    )
    no_repo_path_dependency = _verify_no_readiness_claims_in_payloads(dist, reasons) and no_repo_path_dependency
    runtime_import_verified = _verify_runtime_import_from_dist(dist, reasons, evidence)

    slm_result = verify_embedded_slm_assets(dist / "models/slm/manifest.json")
    embedded_slm_assets_verified = slm_result.passed
    reasons.extend(slm_result.reasons if not slm_result.passed else ("embedded_slm_assets_verified",))
    evidence.extend(slm_result.evidence)

    if run_smoke:
        smoke_passed = _run_distribution_smoke(dist, reasons, evidence)
        if smoke_passed:
            post_smoke_manifest_verified = _verify_manifest_files_match_dist(dist, manifest, reasons)
            post_smoke_checksums_verified = _verify_checksums(dist, reasons)
            if not (post_smoke_manifest_verified and post_smoke_checksums_verified):
                reasons.append("desktop_distribution_smoke_mutated_artifact")
                smoke_passed = False
            manifest_verified = manifest_verified and post_smoke_manifest_verified
            checksums_verified = checksums_verified and post_smoke_checksums_verified
    else:
        reasons.append("desktop_distribution_smoke_not_requested")

    file_count = len(_collect_dist_files(dist, exclude=set())) if dist.is_dir() else 0
    passed = (
        bool(manifest)
        and manifest_verified
        and required_files_ok
        and checksums_verified
        and no_repo_path_dependency
        and runtime_import_verified
        and embedded_slm_assets_verified
        and (smoke_passed if run_smoke else True)
    )
    if passed:
        reasons.append("desktop_distribution_verified")
    return DesktopDistributionResult(
        passed=passed,
        proof_level="active" if passed else "active_failed",
        checked_at=now,
        dist_dir=str(dist),
        manifest_path=str(manifest_path),
        checksums_path=str(checksums_path),
        file_count=file_count,
        checksums_verified=checksums_verified,
        manifest_verified=manifest_verified,
        no_repo_path_dependency=no_repo_path_dependency,
        runtime_import_verified=runtime_import_verified,
        embedded_slm_assets_verified=embedded_slm_assets_verified,
        smoke_passed=smoke_passed,
        production_ready=False,
        desktop_release_ready=False,
        reasons=tuple(dict.fromkeys(reasons)),
        evidence=tuple(dict.fromkeys(evidence)),
    )


def _prepare_dist_dir(dist: Path) -> None:
    if dist.exists():
        marker = dist / DIST_MANIFEST
        if marker.exists():
            manifest = _read_json(marker)
            if manifest.get("artifact_type") != "nova_auth_desktop_distribution":
                raise RuntimeError("refusing to overwrite non NOVA-AUTH desktop distribution")
        elif any(dist.iterdir()):
            raise RuntimeError("refusing to overwrite non-empty unmarked distribution directory")
        shutil.rmtree(dist)
    dist.mkdir(parents=True, exist_ok=True)


def _copy_payload(root: Path, dist: Path) -> None:
    for relative in COPY_DIRS:
        source = root / relative
        target = dist / relative
        if not source.is_dir():
            raise RuntimeError(f"desktop distribution source directory missing:{relative}")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, target, ignore=_copy_ignore)
    for relative in COPY_FILES:
        source = root / relative
        if not source.is_file():
            raise RuntimeError(f"desktop distribution source file missing:{relative}")
        target = dist / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    for relative in COPY_SCRIPT_FILES:
        source = root / relative
        if not source.is_file():
            raise RuntimeError(f"desktop distribution script missing:{relative}")
        target = dist / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)


def _copy_ignore(_directory: str, names: list[str]) -> set[str]:
    return {name for name in names if name in EXCLUDED_DIR_NAMES or name.endswith((".pyc", ".pyo"))}


def _write_entrypoints(dist: Path) -> None:
    entrypoints = {
        "bootstrap.cmd": """@echo off
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONPATH=%~dp0"
python "%~dp0scripts\\desktop_bootstrap.py" --policy-source-dir "%~dp0policies" --slm-manifest "%~dp0models\\slm\\manifest.json" %*
""",
        "smoke.cmd": """@echo off
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONPATH=%~dp0"
python "%~dp0scripts\\run_desktop_package_smoke.py" --policy-source-dir "%~dp0policies" --slm-manifest "%~dp0models\\slm\\manifest.json" %*
""",
        "run-api.cmd": """@echo off
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONPATH=%~dp0"
if "%NOVA_AUTH_DESKTOP_DATA_DIR%"=="" set "NOVA_AUTH_DESKTOP_DATA_DIR=%LOCALAPPDATA%\\NOVA-AUTH"
set "NOVA_AUTH_RUNTIME_MODE=desktop_local"
set "NOVA_AUTH_SLM_MANIFEST_PATH=%~dp0models\\slm\\manifest.json"
python -m uvicorn nova_auth.interfaces.http.main:app --host 127.0.0.1 --port 8765
""",
        "verify.cmd": """@echo off
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONPATH=%~dp0"
python "%~dp0scripts\\verify_desktop_distribution.py" --dist "%~dp0." %*
""",
    }
    for name, content in entrypoints.items():
        (dist / name).write_text(content, encoding="utf-8", newline="\r\n")


def _write_first_run(root: Path, dist: Path) -> None:
    source = root / "packaging/desktop/FIRST_RUN.md"
    if not source.is_file():
        raise RuntimeError("desktop first-run doc missing")
    shutil.copy2(source, dist / "FIRST_RUN.md")


def _write_evidence_summary(
    root: Path,
    dist: Path,
    *,
    evidence_summary: dict[str, Any] | None = None,
) -> None:
    if evidence_summary is not None:
        target = dist / "evidence/production_evidence_summary.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(evidence_summary, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return
    section_status: dict[str, Any] = {}
    summary = {
        "schema_version": "1.0",
        "source": "desktop_distribution_no_evidence_summary_supplied",
        "mvp_status": "unknown",
        "production_ready": False,
        "production_status": "blocked",
        "summary_complete": False,
        "blocked_sections": [],
        "desktop_package": _mapping(section_status).get("desktop_package", {}),
        "desktop_distribution": _mapping(section_status).get("desktop_distribution", {}),
        "desktop_clean_room_smoke": _mapping(section_status).get(
            "desktop_clean_room_smoke",
            {},
        ),
        "embedded_slm_runtime": _mapping(section_status).get("embedded_slm_runtime", {}),
        "tests": _mapping(section_status).get("tests", {}),
        "reasons": [
            "explicit_evidence_summary_not_supplied",
            "desktop_distribution_not_production_readiness",
        ],
    }
    target = dist / "evidence/production_evidence_summary.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _distribution_manifest(
    *,
    generated_at: datetime,
    desktop_packaging_manifest: dict[str, object],
    files: list[dict[str, object]],
) -> dict[str, object]:
    return {
        "schema_version": "1.0",
        "artifact_type": "nova_auth_desktop_distribution",
        "target": DIST_NAME,
        "generated_at": generated_at.isoformat(),
        "production_ready": False,
        "desktop_release_ready": False,
        "requires_docker": False,
        "requires_host_postgres": False,
        "requires_host_opa": False,
        "requires_local_gpu": False,
        "no_repo_path_dependency": True,
        "entrypoints": {
            "bootstrap": "bootstrap.cmd",
            "smoke": "smoke.cmd",
            "run_api": "run-api.cmd",
            "verify": "verify.cmd",
        },
        "desktop_packaging_manifest": desktop_packaging_manifest,
        "embedded_slm": desktop_packaging_manifest.get("embedded_slm", {}),
        "files": files,
        "reasons": [
            "desktop_distribution_is_not_production_readiness",
            "desktop_distribution_checksums_required",
            "embedded_slm_proposal_only",
        ],
    }


def _collect_dist_files(dist: Path, *, exclude: set[str]) -> list[dict[str, object]]:
    files: list[dict[str, object]] = []
    if not dist.is_dir():
        return files
    for path in sorted(item for item in dist.rglob("*") if item.is_file()):
        relative = path.relative_to(dist).as_posix()
        if relative in exclude:
            continue
        files.append(
            {
                "path": relative,
                "sha256": _sha256_file(path),
                "size_bytes": path.stat().st_size,
            }
        )
    return files


def _write_checksums(dist: Path) -> None:
    files = _collect_dist_files(dist, exclude={DIST_CHECKSUMS})
    lines = [f"{item['sha256'].removeprefix('sha256:')}  {item['path']}" for item in files]
    (dist / DIST_CHECKSUMS).write_text("\n".join(lines) + "\n", encoding="utf-8")


def _verify_manifest_contract(manifest: dict[str, Any], reasons: list[str]) -> bool:
    ok = True
    expected = {
        "artifact_type": "nova_auth_desktop_distribution",
        "production_ready": False,
        "desktop_release_ready": False,
        "no_repo_path_dependency": True,
    }
    for key, value in expected.items():
        if manifest.get(key) != value:
            reasons.append(f"desktop_distribution_manifest_invalid:{key}")
            ok = False
    embedded_slm = _mapping(manifest.get("embedded_slm"))
    for key, value in {
        "proposal_only": True,
        "production_authority": False,
        "runtime_download_allowed": False,
        "external_network_required": False,
        "production_ready": False,
    }.items():
        if embedded_slm.get(key) != value:
            reasons.append(f"desktop_distribution_embedded_slm_invalid:{key}")
            ok = False
    desktop_packaging_manifest = _mapping(manifest.get("desktop_packaging_manifest"))
    if desktop_packaging_manifest.get("production_ready") is not False:
        reasons.append("desktop_distribution_manifest_invalid:desktop_packaging_manifest.production_ready")
        ok = False
    policy_runtime_bundle = _mapping(desktop_packaging_manifest.get("policy_runtime_bundle"))
    if policy_runtime_bundle.get("production_ready") is not False:
        reasons.append(
            "desktop_distribution_manifest_invalid:"
            "desktop_packaging_manifest.policy_runtime_bundle.production_ready"
        )
        ok = False
    for asset in desktop_packaging_manifest.get("assets", []):
        if isinstance(asset, dict):
            asset_path = asset.get("path")
            if not isinstance(asset_path, str) or not _relative_path_is_safe(asset_path):
                reasons.append(f"desktop_distribution_manifest_file_path_unsafe:{asset_path}")
                ok = False
            else:
                ok = _verify_packaging_asset(asset, reasons) and ok
    for asset in embedded_slm.get("assets", []):
        if isinstance(asset, dict):
            asset_path = asset.get("path")
            if not isinstance(asset_path, str) or not _relative_path_is_safe(asset_path):
                reasons.append(f"desktop_distribution_manifest_file_path_unsafe:{asset_path}")
                ok = False
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        reasons.append("desktop_distribution_manifest_files_missing")
        ok = False
    return ok


def _verify_packaging_asset(asset: dict[str, Any], reasons: list[str]) -> bool:
    relative = asset.get("path")
    expected_sha256 = asset.get("sha256")
    expected_size = asset.get("size_bytes")
    if not isinstance(relative, str):
        reasons.append(f"desktop_distribution_packaging_asset_path_invalid:{relative}")
        return False
    if not isinstance(expected_sha256, str) or not expected_sha256.startswith("sha256:"):
        reasons.append(f"desktop_distribution_packaging_asset_hash_invalid:{relative}")
        return False
    if not isinstance(expected_size, int) or expected_size < 0:
        reasons.append(f"desktop_distribution_packaging_asset_size_invalid:{relative}")
        return False
    return True


def _verify_manifest_files_match_dist(
    dist: Path,
    manifest: dict[str, Any],
    reasons: list[str],
) -> bool:
    raw_files = manifest.get("files")
    if not isinstance(raw_files, list):
        reasons.append("desktop_distribution_manifest_files_missing")
        return False
    manifest_paths: set[str] = set()
    ok = True
    for item in raw_files:
        if not isinstance(item, dict):
            reasons.append("desktop_distribution_manifest_file_invalid")
            ok = False
            continue
        relative = item.get("path")
        sha256 = item.get("sha256")
        size_bytes = item.get("size_bytes")
        if not isinstance(relative, str) or not _relative_path_is_safe(relative):
            reasons.append(f"desktop_distribution_manifest_file_path_unsafe:{relative}")
            ok = False
            continue
        if relative in manifest_paths:
            reasons.append(f"desktop_distribution_manifest_file_duplicated:{relative}")
            ok = False
        manifest_paths.add(relative)
        path = dist / relative
        if not path.is_file():
            reasons.append(f"desktop_distribution_manifest_file_missing:{relative}")
            ok = False
            continue
        if not isinstance(sha256, str) or sha256 != _sha256_file(path):
            reasons.append(f"desktop_distribution_manifest_file_hash_mismatch:{relative}")
            ok = False
        if not isinstance(size_bytes, int) or size_bytes != path.stat().st_size:
            reasons.append(f"desktop_distribution_manifest_file_size_mismatch:{relative}")
            ok = False
    actual_paths = {
        path.relative_to(dist).as_posix()
        for path in dist.rglob("*")
        if path.is_file()
        and path.relative_to(dist).as_posix() not in {DIST_MANIFEST, DIST_CHECKSUMS}
    }
    if actual_paths != manifest_paths:
        for relative in sorted(actual_paths - manifest_paths):
            reasons.append(f"desktop_distribution_manifest_untracked_file:{relative}")
        for relative in sorted(manifest_paths - actual_paths):
            reasons.append(f"desktop_distribution_manifest_listed_missing_file:{relative}")
        ok = False
    return ok


def _verify_script_allowlist(dist: Path, reasons: list[str]) -> bool:
    ok = True
    scripts_dir = dist / "scripts"
    if not scripts_dir.is_dir():
        reasons.append("desktop_distribution_scripts_dir_missing")
        return False
    actual_scripts = {
        path.relative_to(dist).as_posix()
        for path in scripts_dir.rglob("*")
        if path.is_file()
    }
    unexpected = actual_scripts - ALLOWED_SCRIPT_FILES
    missing = ALLOWED_SCRIPT_FILES - actual_scripts
    for relative in sorted(unexpected):
        reasons.append(f"desktop_distribution_script_not_allowed:{relative}")
        ok = False
    for relative in sorted(missing):
        reasons.append(f"desktop_distribution_allowed_script_missing:{relative}")
        ok = False
    return ok


def _verify_packaging_assets_match_dist(
    dist: Path,
    manifest: dict[str, Any],
    reasons: list[str],
) -> bool:
    ok = True
    desktop_packaging_manifest = _mapping(manifest.get("desktop_packaging_manifest"))
    for asset in desktop_packaging_manifest.get("assets", []):
        if not isinstance(asset, dict):
            reasons.append("desktop_distribution_packaging_asset_invalid")
            ok = False
            continue
        relative = asset.get("path")
        if not isinstance(relative, str) or not _relative_path_is_safe(relative):
            reasons.append(f"desktop_distribution_manifest_file_path_unsafe:{relative}")
            ok = False
            continue
        path = dist / relative
        if not path.is_file():
            reasons.append(f"desktop_distribution_packaging_asset_missing:{relative}")
            ok = False
            continue
        if asset.get("sha256") != _sha256_file(path):
            reasons.append(f"desktop_distribution_packaging_asset_hash_mismatch:{relative}")
            ok = False
        if asset.get("size_bytes") != path.stat().st_size:
            reasons.append(f"desktop_distribution_packaging_asset_size_mismatch:{relative}")
            ok = False
    return ok


def _verify_required_files(dist: Path, reasons: list[str]) -> bool:
    ok = True
    for relative in REQUIRED_DIST_FILES:
        if not (dist / relative).is_file():
            reasons.append(f"desktop_distribution_required_file_missing:{relative}")
            ok = False
    return ok


def _verify_checksums(dist: Path, reasons: list[str]) -> bool:
    checksums_path = dist / DIST_CHECKSUMS
    ok = True
    seen: set[str] = set()
    for line in checksums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split(maxsplit=1)
        if len(parts) != 2:
            reasons.append("desktop_distribution_checksum_line_invalid")
            ok = False
            continue
        expected, raw_relative = parts
        relative = raw_relative.strip()
        if (
            len(expected) != 64
            or any(char not in "0123456789abcdefABCDEF" for char in expected)
        ):
            reasons.append(f"desktop_distribution_checksum_hash_invalid:{relative}")
            ok = False
        if not _relative_path_is_safe(relative):
            reasons.append(f"desktop_distribution_checksum_path_unsafe:{relative}")
            ok = False
            continue
        if relative in seen:
            reasons.append(f"desktop_distribution_checksum_path_duplicated:{relative}")
            ok = False
        seen.add(relative)
        path = dist / relative
        if not path.is_file():
            reasons.append(f"desktop_distribution_checksum_file_missing:{relative}")
            ok = False
            continue
        observed = _sha256_file(path).removeprefix("sha256:")
        if observed != expected:
            reasons.append(f"desktop_distribution_checksum_mismatch:{relative}")
            ok = False
    if DIST_MANIFEST not in seen:
        reasons.append("desktop_distribution_manifest_not_in_checksums")
        ok = False
    actual = {
        path.relative_to(dist).as_posix()
        for path in dist.rglob("*")
        if path.is_file() and path.relative_to(dist).as_posix() != DIST_CHECKSUMS
    }
    if actual != seen:
        for relative in sorted(actual - seen):
            reasons.append(f"desktop_distribution_checksum_untracked_file:{relative}")
        for relative in sorted(seen - actual):
            reasons.append(f"desktop_distribution_checksum_listed_missing_file:{relative}")
        ok = False
    return ok


def _verify_no_path_leakage(
    dist: Path,
    *,
    forbidden_path_markers: tuple[str, ...],
    reasons: list[str],
) -> bool:
    ok = True
    normalized_markers = tuple(marker for marker in forbidden_path_markers if marker)
    for path in sorted(item for item in dist.rglob("*") if item.is_file()):
        relative = path.relative_to(dist).as_posix()
        if path.is_symlink():
            reasons.append(f"desktop_distribution_symlink_forbidden:{relative}")
            ok = False
        if not _relative_path_is_safe(relative):
            reasons.append(f"desktop_distribution_file_path_unsafe:{relative}")
            ok = False
        if path.suffix.lower() not in TEXT_SCAN_SUFFIXES:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for marker in normalized_markers:
            if marker in text:
                reasons.append(f"desktop_distribution_forbidden_path_leaked:{relative}")
                ok = False
        if _contains_absolute_path_literal(
            text,
            include_posix_markers=path.suffix.lower() != ".py",
        ):
            reasons.append(f"desktop_distribution_absolute_path_leaked:{relative}")
            ok = False
    return ok


def _verify_no_readiness_claims_in_payloads(dist: Path, reasons: list[str]) -> bool:
    ok = True
    for path in sorted(item for item in dist.rglob("*.json") if item.is_file()):
        relative = path.relative_to(dist).as_posix()
        payload = _read_json(path)
        if not payload:
            continue
        for dotted_path in _true_readiness_paths(payload):
            reasons.append(
                f"desktop_distribution_proof_claimed_production_ready:{relative}:{dotted_path}"
            )
            ok = False
    return ok


def _true_readiness_paths(value: Any, prefix: str = "") -> tuple[str, ...]:
    readiness_keys = {
        "production_ready",
        "desktop_release_ready",
        "release_ready",
        "desktop_smb_ready",
        "enterprise_production_ready",
    }
    ready_status_keys = {
        "production_status",
        "release_production_status",
        "desktop_release_status",
        "desktop_smb_status",
        "enterprise_production_status",
    }
    ready_status_values = {"ready", "production_ready", "release_ready", "passed", "accepted"}
    true_readiness_values = {"true", "1", "yes"}
    paths: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            current = f"{prefix}.{key}" if prefix else str(key)
            if key in readiness_keys and (
                item is True
                or (
                    isinstance(item, str)
                    and item.strip().lower() in true_readiness_values
                )
            ):
                paths.append(current)
            if (
                key in ready_status_keys
                and isinstance(item, str)
                and item.strip().lower() in ready_status_values
            ):
                paths.append(current)
            paths.extend(_true_readiness_paths(item, current))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            current = f"{prefix}[{index}]"
            paths.extend(_true_readiness_paths(item, current))
    return tuple(paths)


def _contains_absolute_path_literal(text: str, *, include_posix_markers: bool = True) -> bool:
    windows_drive_path = re.search(r"(?i)\b[a-z]:[\\/]", text) is not None
    unc_path = re.search(r"\\\\[^\\/\s]+[\\/][^\\/\s]+", text) is not None
    posix_path = include_posix_markers and any(marker in text for marker in ABSOLUTE_PATH_MARKERS)
    return windows_drive_path or unc_path or posix_path


def _verify_runtime_import_from_dist(dist: Path, reasons: list[str], evidence: list[str]) -> bool:
    # Resolve dist so the containment check compares like with like: the imported path is
    # resolve()d below, and an unresolved dist (e.g. passed as "<dir>\." from verify.cmd,
    # or a %TEMP% path reached through a junction) would otherwise make is_relative_to
    # spuriously false even though the import genuinely comes from the distribution.
    dist = Path(dist).resolve()
    env = os.environ.copy()
    env["PYTHONPATH"] = str(dist)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                "from pathlib import Path; import nova_auth; print(Path(nova_auth.__file__).resolve())",
            ],
            cwd=dist,
            env=env,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        reasons.append("desktop_distribution_runtime_import_timeout")
        return False
    if completed.returncode != 0:
        reasons.append("desktop_distribution_runtime_import_failed")
        return False
    imported_path = Path(completed.stdout.strip()).resolve()
    try:
        inside_dist = imported_path.is_relative_to(dist)
    except OSError:
        inside_dist = False
    if not inside_dist:
        reasons.append("desktop_distribution_runtime_import_not_from_dist")
        return False
    evidence.append(f"nova_auth_import:{imported_path}")
    return True


def _run_distribution_smoke(dist: Path, reasons: list[str], evidence: list[str]) -> bool:
    data_dir = Path(tempfile.mkdtemp(prefix="nova-auth-desktop-dist-smoke-"))
    env = os.environ.copy()
    for key in ENV_KEYS_TO_CLEAR_FOR_SMOKE:
        env.pop(key, None)
    env["PYTHONPATH"] = str(dist)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    try:
        completed = subprocess.run(
            [
                sys.executable,
                "scripts/run_desktop_package_smoke.py",
                "--data-dir",
                str(data_dir),
                "--slm-manifest",
                str(dist / "models/slm/manifest.json"),
            ],
            cwd=dist,
            env=env,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=180,
        )
    except subprocess.TimeoutExpired:
        reasons.append("desktop_distribution_smoke_timeout")
        return False
    finally:
        if data_dir.exists():
            shutil.rmtree(data_dir)
    payload = _extract_json(completed.stdout)
    smoke = _mapping(payload.get("desktop_package_smoke"))
    if completed.returncode != 0:
        reasons.append("desktop_distribution_smoke_command_failed")
    if smoke.get("embedded_slm_smoke_passed") is not True:
        reasons.append("desktop_distribution_smoke_embedded_slm_failed")
    if smoke.get("production_ready") is not False:
        reasons.append("desktop_distribution_smoke_claimed_production_ready")
    manifest_evidence = [
        str(item)
        for item in smoke.get("evidence", [])
        if str(item).startswith("embedded_slm_manifest:")
    ]
    if not manifest_evidence:
        reasons.append("desktop_distribution_smoke_missing_slm_manifest_evidence")
        return False
    for item in manifest_evidence:
        manifest_path = Path(item.removeprefix("embedded_slm_manifest:")).resolve()
        try:
            inside_dist = manifest_path.is_relative_to(dist)
        except OSError:
            inside_dist = False
        if not inside_dist:
            reasons.append("desktop_distribution_smoke_slm_manifest_not_from_dist")
            return False
    if completed.returncode == 0 and smoke.get("smoke_passed") is True:
        reasons.append("desktop_distribution_smoke_passed")
        evidence.extend(str(item) for item in smoke.get("evidence", []) if item)
        return True
    return False


def _relative_path_is_safe(path: str) -> bool:
    posix = PurePosixPath(path)
    windows = PureWindowsPath(path)
    return not (
        "\\" in path
        or ":" in path
        or posix.is_absolute()
        or windows.is_absolute()
        or windows.drive
        or ".." in posix.parts
        or ".." in windows.parts
    )


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _extract_json(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if not stripped:
        return {}
    try:
        value = json.loads(stripped)
    except json.JSONDecodeError:
        value = None
    if isinstance(value, dict):
        return value
    decoder = json.JSONDecoder()
    for index, char in enumerate(stripped):
        if char != "{":
            continue
        try:
            value, _end = decoder.raw_decode(stripped[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return {}


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("desktop distribution timestamp must be timezone-aware")
    return value.astimezone(UTC)


def build_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build NOVA-AUTH desktop distribution.")
    parser.add_argument("--project-root", default=".")
    parser.add_argument("--dist", default=str(Path("dist") / DIST_NAME))
    parser.add_argument(
        "--skip-smoke",
        action="store_true",
        help="Build and verify layout without running the release-grade desktop smoke.",
    )
    parser.add_argument(
        "--evidence-summary",
        default=None,
        help="JSON file to embed as the desktop production evidence summary.",
    )
    args = parser.parse_args(argv)
    evidence_summary = _read_json(Path(args.evidence_summary)) if args.evidence_summary else None
    result = build_desktop_distribution(
        project_root=args.project_root,
        dist_dir=args.dist,
        run_smoke=not args.skip_smoke,
        evidence_summary=evidence_summary,
    )
    print(json.dumps({"desktop_distribution_build": result.to_dict()}, sort_keys=True))
    return 0 if result.passed else 2


def verify_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify NOVA-AUTH desktop distribution.")
    parser.add_argument("--dist", default=str(Path("dist") / DIST_NAME))
    parser.add_argument("--forbidden-path", action="append", default=[])
    parser.add_argument("--run-smoke", action="store_true")
    args = parser.parse_args(argv)
    result = verify_desktop_distribution(
        dist_dir=args.dist,
        forbidden_path_markers=tuple(args.forbidden_path),
        run_smoke=args.run_smoke,
    )
    print(json.dumps({"desktop_distribution_verification": result.to_dict()}, sort_keys=True))
    return 0 if result.passed else 2
