from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ARTIFACT_MANIFEST_NAME = "artifact_manifest.json"
ARTIFACT_TYPE = "nova_auth_desktop_standalone_executable"
EXE_NAME = "nova-auth-desktop.exe"
# Path segments that must never appear inside a clean commercial artifact. Repo tests are
# forbidden only at the artifact root: third-party libraries legitimately ship their own
# `tests` subpackages under `_internal/` and those are not a repo leak.
FORBIDDEN_SEGMENTS_ANYWHERE = (".git", "__pycache__", ".pytest_cache")
FORBIDDEN_TOP_LEVEL_SEGMENTS = ("tests",)
FORBIDDEN_FILENAMES = (".env",)
# Required bundled resources for an autonomous offline runtime.
REQUIRED_BUNDLED_RELATIVE = (
    "policies/nova_auth.rego",
    "policies/nova_auth_test.rego",
    "policies/golden/mvp_policy_golden_corpus.json",
)
# Repo path markers that must not be baked into artifact text files.
REPO_PATH_MARKERS = ("nova-auth-Iteración", "Systema_Business_Intelligence")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def build_artifact_manifest(
    artifact_dir: str | Path,
    *,
    build_id: str,
    app_version: str,
    built_at: datetime | None = None,
    build_machine_note: str = "local_build",
    opa_pin: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute the hash manifest for a built one-folder artifact."""

    root = Path(artifact_dir)
    if not root.is_dir():
        raise RuntimeError(f"artifact_dir_missing:{root}")
    files: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if relative == ARTIFACT_MANIFEST_NAME:
            continue
        files[relative] = sha256_file(path)
    exe_relative = next(
        (rel for rel in files if rel.endswith(EXE_NAME)),
        "",
    )
    return {
        "schema_version": "1.0",
        "artifact_type": ARTIFACT_TYPE,
        "build_id": build_id,
        "app_version": app_version,
        "built_at": _utc(built_at).isoformat(),
        "build_machine_note": build_machine_note,
        "exe_relative_path": exe_relative,
        "exe_sha256": files.get(exe_relative, ""),
        "file_count": len(files),
        "files": files,
        "opa_pin": opa_pin,
        "production_ready": False,
        "desktop_smb_ready": False,
        "enterprise_production_ready": False,
        "artifact_signed": False,
    }


def write_artifact_manifest(artifact_dir: str | Path, manifest: dict[str, Any]) -> Path:
    root = Path(artifact_dir)
    path = root / ARTIFACT_MANIFEST_NAME
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def verify_artifact(  # noqa: PLR0912
    artifact_dir: str | Path,
    *,
    forbidden_tokens: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Verify a built artifact: hashes, no-repo-import, bundled assets, secret scan.

    This does not require PyInstaller; it inspects the produced folder. The actual `.exe`
    `--version` smoke is run separately by the build/verify scripts when the exe exists.
    """

    root = Path(artifact_dir)
    blockers: list[str] = []
    warnings: list[str] = []
    if not root.is_dir():
        return {"passed": False, "blockers": ["artifact_dir_missing"], "warnings": [], "production_ready": False}

    manifest_path = root / ARTIFACT_MANIFEST_NAME
    if not manifest_path.is_file():
        return {"passed": False, "blockers": ["artifact_manifest_missing"], "warnings": [], "production_ready": False}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"passed": False, "blockers": ["artifact_manifest_malformed"], "warnings": [], "production_ready": False}

    if manifest.get("artifact_type") != ARTIFACT_TYPE:
        blockers.append("artifact_type_invalid")
    if manifest.get("production_ready") is not False:
        blockers.append("artifact_claims_production_ready")
    if manifest.get("desktop_smb_ready") is True:
        blockers.append("artifact_claims_desktop_smb_ready")

    declared = manifest.get("files")
    if not isinstance(declared, dict) or not declared:
        return {"passed": False, "blockers": ["artifact_manifest_files_invalid"], "warnings": warnings, "production_ready": False}

    actual = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and path.relative_to(root).as_posix() != ARTIFACT_MANIFEST_NAME
    }
    for relative, expected_hash in declared.items():
        path = root / relative
        if not path.is_file():
            blockers.append(f"artifact_file_missing:{relative}")
            continue
        if sha256_file(path) != expected_hash:
            blockers.append(f"artifact_file_hash_mismatch:{relative}")
    for relative in sorted(actual - set(declared)):
        blockers.append(f"artifact_untracked_file:{relative}")

    for relative in actual:
        parts = relative.split("/")
        if any(part in FORBIDDEN_SEGMENTS_ANYWHERE for part in parts):
            blockers.append(f"artifact_contains_forbidden_path:{relative}")
        elif parts[0] in FORBIDDEN_TOP_LEVEL_SEGMENTS:
            blockers.append(f"artifact_contains_forbidden_path:{relative}")
        elif parts[-1] in FORBIDDEN_FILENAMES:
            blockers.append(f"artifact_contains_forbidden_path:{relative}")

    for required in REQUIRED_BUNDLED_RELATIVE:
        if not any(relative.endswith(required) for relative in actual):
            blockers.append(f"artifact_missing_bundled_asset:{required}")

    if not manifest.get("exe_relative_path"):
        blockers.append("artifact_exe_missing_from_manifest")

    leak_hits = _scan_repo_path_and_secret_leaks(root, actual, forbidden_tokens)
    blockers.extend(leak_hits)

    if manifest.get("artifact_signed") is not True:
        # Honest commercial-gate posture: unsigned artifacts are implementation evidence only.
        warnings.append("artifact_unsigned_blocks_commercial_gate")

    return {
        "passed": not blockers,
        "blockers": sorted(set(blockers)),
        "warnings": sorted(set(warnings)),
        "artifact_type": manifest.get("artifact_type"),
        "exe_relative_path": manifest.get("exe_relative_path"),
        "exe_sha256": manifest.get("exe_sha256"),
        "file_count": len(declared),
        "production_ready": False,
        "desktop_smb_ready": False,
        "artifact_signed": bool(manifest.get("artifact_signed")),
    }


def _scan_repo_path_and_secret_leaks(
    root: Path,
    relatives: set[str],
    forbidden_tokens: tuple[str, ...],
) -> list[str]:
    hits: list[str] = []
    text_suffixes = {".json", ".txt", ".md", ".toml", ".cfg", ".rego", ".yaml", ".yml", ".py"}
    tokens = tuple(token for token in forbidden_tokens if token)
    for relative in sorted(relatives):
        path = root / relative
        if path.suffix.lower() not in text_suffixes:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for marker in REPO_PATH_MARKERS:
            if marker in text:
                hits.append(f"artifact_repo_path_leak:{relative}")
                break
        if tokens and any(token in text for token in tokens):
            hits.append(f"artifact_secret_leak:{relative}")
    return hits


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("artifact timestamp must be timezone-aware")
    return value.astimezone(UTC)
