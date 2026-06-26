from __future__ import annotations

import hashlib
import importlib
import json
import struct
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Literal

EMBEDDED_SLM_MANIFEST_SCHEMA_VERSION = "1.0"
EMBEDDED_SLM_BUNDLE_TYPE = "embedded_slm_assets"
SUPPORTED_EMBEDDED_SLM_FORMATS = ("gguf", "onnx")
SUPPORTED_EMBEDDED_SLM_RUNTIMES = ("llama_cpp", "onnxruntime")
SUPPORTED_EMBEDDED_SLM_RUNTIME_BY_FORMAT = {
    "gguf": "llama_cpp",
    "onnx": "onnxruntime",
}
REQUIRED_ASSET_ROLES = ("model", "license")
GGUF_HEADER_BYTES = 24
SUPPORTED_GGUF_VERSIONS = (1, 2, 3)


@dataclass(frozen=True)
class EmbeddedSLMAsset:
    path: str
    role: Literal["model", "tokenizer", "license", "config"]
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class EmbeddedSLMManifest:
    manifest_path: Path
    schema_version: str
    bundle_type: str
    model_id: str
    provider: str
    model_format: str
    runtime: str
    license_id: str
    proposal_only: bool
    production_authority: bool
    runtime_download_allowed: bool
    external_network_required: bool
    assets: tuple[EmbeddedSLMAsset, ...]
    notes: tuple[str, ...]

    @property
    def root_dir(self) -> Path:
        return self.manifest_path.parent


@dataclass(frozen=True)
class EmbeddedSLMVerificationResult:
    passed: bool
    proof_level: str
    checked_at: datetime
    manifest_path: str
    model_id: str
    provider: str
    model_format: str
    runtime: str
    proposal_only: bool
    production_authority: bool
    runtime_download_allowed: bool
    external_network_required: bool
    assets_verified: bool
    model_format_probe_verified: bool
    blocked_by_missing_assets: bool
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "proof_level": self.proof_level,
            "checked_at": self.checked_at.isoformat(),
            "manifest_path": self.manifest_path,
            "model_id": self.model_id,
            "provider": self.provider,
            "model_format": self.model_format,
            "runtime": self.runtime,
            "proposal_only": self.proposal_only,
            "production_authority": self.production_authority,
            "runtime_download_allowed": self.runtime_download_allowed,
            "external_network_required": self.external_network_required,
            "assets_verified": self.assets_verified,
            "model_format_probe_verified": self.model_format_probe_verified,
            "blocked_by_missing_assets": self.blocked_by_missing_assets,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
        }


class EmbeddedSLMManifestError(RuntimeError):
    """Embedded SLM asset manifest is invalid."""


def load_embedded_slm_manifest(path: str | Path) -> EmbeddedSLMManifest:
    manifest_path = Path(path)
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise EmbeddedSLMManifestError(f"embedded_slm_manifest_missing:{manifest_path}") from exc
    except json.JSONDecodeError as exc:
        raise EmbeddedSLMManifestError("embedded_slm_manifest_invalid_json") from exc
    if not isinstance(payload, dict):
        raise EmbeddedSLMManifestError("embedded_slm_manifest_root_must_be_object")
    return parse_embedded_slm_manifest(payload, manifest_path=manifest_path)


def parse_embedded_slm_manifest(
    payload: dict[str, Any],
    *,
    manifest_path: str | Path,
) -> EmbeddedSLMManifest:
    schema_version = _required_string(payload, "schema_version")
    bundle_type = _required_string(payload, "bundle_type")
    model_id = _required_string(payload, "model_id")
    provider = _required_string(payload, "provider")
    model_format = _required_string(payload, "model_format")
    runtime = _required_string(payload, "runtime")
    license_id = _required_string(payload, "license_id")
    proposal_only = _required_bool(payload, "proposal_only")
    production_authority = _required_bool(payload, "production_authority")
    runtime_download_allowed = _required_bool(payload, "runtime_download_allowed")
    external_network_required = _required_bool(payload, "external_network_required")
    raw_assets = payload.get("assets")
    if not isinstance(raw_assets, list) or not raw_assets:
        raise EmbeddedSLMManifestError("embedded_slm_assets_must_not_be_empty")
    assets = tuple(_parse_asset(item) for item in raw_assets)
    notes = tuple(str(item).strip() for item in payload.get("notes", []) if str(item).strip())

    _validate_contract(
        schema_version=schema_version,
        bundle_type=bundle_type,
        model_format=model_format,
        runtime=runtime,
        license_id=license_id,
        proposal_only=proposal_only,
        production_authority=production_authority,
        runtime_download_allowed=runtime_download_allowed,
        external_network_required=external_network_required,
        assets=assets,
    )
    return EmbeddedSLMManifest(
        manifest_path=Path(manifest_path),
        schema_version=schema_version,
        bundle_type=bundle_type,
        model_id=model_id,
        provider=provider,
        model_format=model_format,
        runtime=runtime,
        license_id=license_id,
        proposal_only=proposal_only,
        production_authority=production_authority,
        runtime_download_allowed=runtime_download_allowed,
        external_network_required=external_network_required,
        assets=assets,
        notes=notes,
    )


def verify_embedded_slm_assets(
    manifest_path: str | Path,
    *,
    allow_missing: bool = False,
    checked_at: datetime | None = None,
) -> EmbeddedSLMVerificationResult:
    now = _utc(checked_at)
    try:
        manifest = load_embedded_slm_manifest(manifest_path)
    except EmbeddedSLMManifestError as exc:
        return _verification_failed(
            checked_at=now,
            manifest_path=Path(manifest_path),
            reasons=(str(exc),),
        )

    reasons: list[str] = []
    evidence: list[str] = []
    missing_assets = False
    model_format_probe_verified = False
    for asset in manifest.assets:
        asset_path = manifest.root_dir / asset.path
        if asset_path.is_symlink():
            reasons.append(f"embedded_slm_asset_symlink_forbidden:{asset.path}")
            continue
        if not asset_path.is_file():
            missing_assets = True
            reasons.append(f"embedded_slm_asset_missing:{asset.path}")
            continue
        observed_size = asset_path.stat().st_size
        if observed_size != asset.size_bytes:
            reasons.append(f"embedded_slm_asset_size_mismatch:{asset.path}")
            continue
        observed_hash = sha256_file(asset_path)
        if observed_hash != asset.sha256:
            reasons.append(f"embedded_slm_asset_hash_mismatch:{asset.path}")
            continue
        if asset.role == "model":
            format_probe_failure = _verify_model_format_probe(asset_path, manifest.model_format)
            if format_probe_failure is not None:
                reasons.append(f"{format_probe_failure}:{asset.path}")
                continue
            model_format_probe_verified = True
            evidence.append(f"model_format_probe:{asset.path}:{manifest.model_format}")
        evidence.append(f"{asset.role}:{asset.path}:{observed_hash}")

    if reasons:
        return EmbeddedSLMVerificationResult(
            passed=False,
            proof_level="contract_verified_assets_missing"
            if allow_missing and missing_assets and all("missing" in reason for reason in reasons)
            else "active_failed",
            checked_at=now,
            manifest_path=str(Path(manifest_path)),
            model_id=manifest.model_id,
            provider=manifest.provider,
            model_format=manifest.model_format,
            runtime=manifest.runtime,
            proposal_only=manifest.proposal_only,
            production_authority=manifest.production_authority,
            runtime_download_allowed=manifest.runtime_download_allowed,
            external_network_required=manifest.external_network_required,
            assets_verified=False,
            model_format_probe_verified=model_format_probe_verified,
            blocked_by_missing_assets=missing_assets,
            reasons=tuple(reasons),
            evidence=tuple(evidence),
        )

    return EmbeddedSLMVerificationResult(
        passed=True,
        proof_level="active",
        checked_at=now,
        manifest_path=str(Path(manifest_path)),
        model_id=manifest.model_id,
        provider=manifest.provider,
        model_format=manifest.model_format,
        runtime=manifest.runtime,
        proposal_only=manifest.proposal_only,
        production_authority=manifest.production_authority,
        runtime_download_allowed=manifest.runtime_download_allowed,
        external_network_required=manifest.external_network_required,
        assets_verified=True,
        model_format_probe_verified=model_format_probe_verified,
        blocked_by_missing_assets=False,
        reasons=(
            "embedded_slm_manifest_contract_verified",
            "embedded_slm_assets_hash_verified",
            "embedded_slm_model_format_probe_verified",
            "embedded_slm_proposal_only",
        ),
        evidence=tuple(evidence),
    )


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _parse_asset(value: Any) -> EmbeddedSLMAsset:
    if not isinstance(value, dict):
        raise EmbeddedSLMManifestError("embedded_slm_asset_must_be_object")
    path = _required_string(value, "path")
    role = _required_string(value, "role")
    sha256 = _required_string(value, "sha256")
    size_bytes = value.get("size_bytes")
    if role not in {"model", "tokenizer", "license", "config"}:
        raise EmbeddedSLMManifestError(f"embedded_slm_asset_role_unsupported:{role}")
    _validate_asset_path(path)
    digest = sha256.removeprefix("sha256:")
    if not sha256.startswith("sha256:") or len(digest) != 64 or not _is_hex(digest):
        raise EmbeddedSLMManifestError("embedded_slm_asset_sha256_invalid")
    if not isinstance(size_bytes, int) or size_bytes <= 0:
        raise EmbeddedSLMManifestError("embedded_slm_asset_size_bytes_must_be_positive")
    return EmbeddedSLMAsset(
        path=path,
        role=role,  # type: ignore[arg-type]
        sha256=sha256,
        size_bytes=size_bytes,
    )


def _validate_contract(  # noqa: PLR0912, PLR0913
    *,
    schema_version: str,
    bundle_type: str,
    model_format: str,
    runtime: str,
    license_id: str,
    proposal_only: bool,
    production_authority: bool,
    runtime_download_allowed: bool,
    external_network_required: bool,
    assets: tuple[EmbeddedSLMAsset, ...],
) -> None:
    if schema_version != EMBEDDED_SLM_MANIFEST_SCHEMA_VERSION:
        raise EmbeddedSLMManifestError("embedded_slm_manifest_schema_version_invalid")
    if bundle_type != EMBEDDED_SLM_BUNDLE_TYPE:
        raise EmbeddedSLMManifestError("embedded_slm_manifest_bundle_type_invalid")
    if model_format not in SUPPORTED_EMBEDDED_SLM_FORMATS:
        raise EmbeddedSLMManifestError(f"embedded_slm_model_format_unsupported:{model_format}")
    if runtime not in SUPPORTED_EMBEDDED_SLM_RUNTIMES:
        raise EmbeddedSLMManifestError(f"embedded_slm_runtime_unsupported:{runtime}")
    expected_runtime = SUPPORTED_EMBEDDED_SLM_RUNTIME_BY_FORMAT[model_format]
    if runtime != expected_runtime:
        raise EmbeddedSLMManifestError(
            f"embedded_slm_runtime_mismatch:{model_format}:{runtime}"
        )
    if not license_id.strip():
        raise EmbeddedSLMManifestError("embedded_slm_license_id_required")
    if not proposal_only:
        raise EmbeddedSLMManifestError("embedded_slm_must_be_proposal_only")
    if production_authority:
        raise EmbeddedSLMManifestError("embedded_slm_must_not_have_production_authority")
    if runtime_download_allowed:
        raise EmbeddedSLMManifestError("embedded_slm_runtime_download_forbidden")
    if external_network_required:
        raise EmbeddedSLMManifestError("embedded_slm_external_network_forbidden")
    roles = {asset.role for asset in assets}
    missing_roles = [role for role in REQUIRED_ASSET_ROLES if role not in roles]
    if missing_roles:
        raise EmbeddedSLMManifestError(
            "embedded_slm_required_asset_role_missing:" + ",".join(missing_roles)
        )
    role_counts = Counter(asset.role for asset in assets)
    duplicated_required_roles = [
        role for role in REQUIRED_ASSET_ROLES if role_counts.get(role, 0) > 1
    ]
    if duplicated_required_roles:
        raise EmbeddedSLMManifestError(
            "embedded_slm_required_asset_role_duplicated:"
            + ",".join(duplicated_required_roles)
        )
    path_counts = Counter(asset.path for asset in assets)
    duplicated_paths = sorted(path for path, count in path_counts.items() if count > 1)
    if duplicated_paths:
        raise EmbeddedSLMManifestError(
            "embedded_slm_asset_path_duplicated:" + ",".join(duplicated_paths)
        )


def _required_string(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise EmbeddedSLMManifestError(f"embedded_slm_manifest_{key}_required")
    return value.strip()


def _required_bool(payload: dict[str, Any], key: str) -> bool:
    value = payload.get(key)
    if not isinstance(value, bool):
        raise EmbeddedSLMManifestError(f"embedded_slm_manifest_{key}_must_be_bool")
    return value


def _validate_asset_path(path: str) -> None:
    posix_path = PurePosixPath(path)
    windows_path = PureWindowsPath(path)
    if (
        "\\" in path
        or ":" in path
        or posix_path.is_absolute()
        or windows_path.is_absolute()
        or windows_path.drive
        or ".." in posix_path.parts
        or ".." in windows_path.parts
    ):
        raise EmbeddedSLMManifestError("embedded_slm_asset_path_must_be_relative_safe")


def _verify_model_format_probe(path: Path, model_format: str) -> str | None:
    if model_format == "gguf":
        return _verify_gguf_probe(path)
    if model_format == "onnx":
        return _verify_onnx_probe(path)
    return f"embedded_slm_model_format_probe_unsupported:{model_format}"


def _verify_gguf_probe(path: Path) -> str | None:
    with path.open("rb") as handle:
        header = handle.read(GGUF_HEADER_BYTES)
    if len(header) < GGUF_HEADER_BYTES:
        return "embedded_slm_model_format_probe_failed:gguf_header_too_short"
    if header[:4] != b"GGUF":
        return "embedded_slm_model_format_probe_failed:gguf_magic"
    version, tensor_count, _metadata_kv_count = struct.unpack("<IQQ", header[4:GGUF_HEADER_BYTES])
    if version not in SUPPORTED_GGUF_VERSIONS:
        return "embedded_slm_model_format_probe_failed:gguf_version"
    if tensor_count <= 0:
        return "embedded_slm_model_format_probe_failed:gguf_tensor_count"
    return None


def _verify_onnx_probe(path: Path) -> str | None:
    if path.suffix.lower() != ".onnx":
        return "embedded_slm_model_format_probe_failed:onnx_extension"
    try:
        onnx = importlib.import_module("onnx")
    except ModuleNotFoundError:
        return "embedded_slm_model_format_probe_unavailable:onnx"
    try:
        model = onnx.load_model(str(path), load_external_data=False)
        onnx.checker.check_model(model)
    except Exception:
        return "embedded_slm_model_format_probe_failed:onnx_checker"
    return None


def _is_hex(value: str) -> bool:
    return all(char in "0123456789abcdefABCDEF" for char in value)


def _verification_failed(
    *,
    checked_at: datetime,
    manifest_path: Path,
    reasons: tuple[str, ...],
) -> EmbeddedSLMVerificationResult:
    return EmbeddedSLMVerificationResult(
        passed=False,
        proof_level="contract_failed",
        checked_at=checked_at,
        manifest_path=str(manifest_path),
        model_id="",
        provider="",
        model_format="",
        runtime="",
        proposal_only=True,
        production_authority=False,
        runtime_download_allowed=False,
        external_network_required=False,
        assets_verified=False,
        model_format_probe_verified=False,
        blocked_by_missing_assets=False,
        reasons=reasons,
    )


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("embedded SLM verification timestamp must be timezone-aware")
    return value.astimezone(UTC)
