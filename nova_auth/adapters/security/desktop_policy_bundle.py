from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DESKTOP_POLICY_BUNDLE_MANIFEST = "desktop_policy_bundle_manifest.json"
GOLDEN_CORPUS_RELATIVE = "golden/mvp_policy_golden_corpus.json"
REQUIRED_POLICY_FILES = (
    "nova_auth.rego",
    "nova_auth_test.rego",
    GOLDEN_CORPUS_RELATIVE,
)
POLICY_DATA_GLOB = "data/*.yaml"
SUPPORTED_POLICY_DOMAINS = ("internal_bi_reporting_ops_sales",)
DEFAULT_OPA_PIN_PATH = Path("tools") / "opa" / "opa_pin.json"


@dataclass(frozen=True)
class DesktopPolicyBundlePreflightResult:
    passed: bool
    proof_level: str
    checked_at: datetime
    bundle_dir: str
    manifest_path: str
    policy_bundle_id: str
    policy_commit_sha: str
    active_infra_verified: bool
    opa_policy_tests_verified: bool
    production_ready: bool
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "proof_level": self.proof_level,
            "checked_at": self.checked_at.isoformat(),
            "bundle_dir": self.bundle_dir,
            "manifest_path": self.manifest_path,
            "policy_bundle_id": self.policy_bundle_id,
            "policy_commit_sha": self.policy_commit_sha,
            "active_infra_verified": self.active_infra_verified,
            "opa_policy_tests_verified": self.opa_policy_tests_verified,
            "production_ready": self.production_ready,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
        }


def install_desktop_policy_bundle(
    *,
    source_dir: str | Path = "policies",
    bundle_dir: str | Path,
    generated_at: datetime | None = None,
    opa_pin_path: str | Path | None = None,
) -> dict[str, Any]:
    source = Path(source_dir)
    target = Path(bundle_dir)
    if not source.exists() or not source.is_dir():
        raise RuntimeError(f"desktop policy source directory missing: {source}")
    target.mkdir(parents=True, exist_ok=True)

    files = _collect_source_policy_files(source)
    for relative in files:
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / relative, destination)

    manifest = _build_manifest(
        bundle_dir=target,
        generated_at=_utc(generated_at),
        opa_pin=_load_opa_pin(opa_pin_path),
    )
    manifest_path = target / DESKTOP_POLICY_BUNDLE_MANIFEST
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def bundle_requires_reinstall(
    bundle_dir: str | Path,
    *,
    source_dir: str | Path = "policies",
) -> bool:
    """True when an installed bundle predates the shipped policy source (upgrade path).

    Upgrade is rebuilt from the trusted shipped source; tampering is never repaired:

    1. a missing required file in the manifest is an upgrade (e.g. a bundle built before
       the golden corpus existed) -> reinstall;
    2. otherwise, distinguish tamper from upgrade by internal consistency:
       - if any installed file no longer matches its OWN manifest-recorded hash, the
         bundle is internally inconsistent (tamper); do NOT reinstall, let the preflight
         fail closed;
       - if the bundle is internally consistent but a required file differs from the
         shipped source of the same name (e.g. the shipped corpus grew new mandatory
         cases), that is a genuine version upgrade -> reinstall from source.

    A corrupt/unreadable manifest is never repaired here and fails closed in preflight.
    """

    target = Path(bundle_dir)
    manifest_path = target / DESKTOP_POLICY_BUNDLE_MANIFEST
    if not manifest_path.exists():
        return True
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    assets = manifest.get("assets")
    if not isinstance(assets, list):
        return False
    asset_index = {
        str(item.get("path", "")): str(item.get("sha256", ""))
        for item in assets
        if isinstance(item, dict)
    }
    if any(required not in asset_index for required in REQUIRED_POLICY_FILES):
        return True

    # Internal consistency: every listed asset must still match its own recorded hash.
    # A mismatch is tamper, not an upgrade — fail closed in preflight, do not reinstall.
    for relative, expected_hash in asset_index.items():
        installed_file = target / relative
        if not installed_file.is_file() or _sha256_file(installed_file) != expected_hash:
            return False

    # Internally consistent: reinstall only if the shipped source is genuinely newer.
    source = Path(source_dir)
    if not source.is_dir():
        return False
    for required in REQUIRED_POLICY_FILES:
        source_file = source / required
        installed_file = target / required
        if source_file.is_file() and _sha256_file(source_file) != _sha256_file(installed_file):
            return True
    return False


def run_desktop_policy_bundle_preflight(  # noqa: PLR0911, PLR0912
    bundle_dir: str | Path,
    *,
    checked_at: datetime | None = None,
) -> DesktopPolicyBundlePreflightResult:
    now = _utc(checked_at)
    root = Path(bundle_dir)
    manifest_path = root / DESKTOP_POLICY_BUNDLE_MANIFEST
    if not root.exists() or not root.is_dir():
        return _failed(
            now=now,
            root=root,
            manifest_path=manifest_path,
            reasons=("desktop_policy_bundle_missing",),
        )
    if not manifest_path.exists():
        return _failed(
            now=now,
            root=root,
            manifest_path=manifest_path,
            reasons=("desktop_policy_bundle_manifest_missing",),
        )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return _failed(
            now=now,
            root=root,
            manifest_path=manifest_path,
            reasons=("desktop_policy_bundle_manifest_invalid", exc.__class__.__name__),
        )

    if manifest.get("schema_version") != "1.0":
        return _failed(
            now=now,
            root=root,
            manifest_path=manifest_path,
            reasons=("desktop_policy_bundle_manifest_schema_invalid",),
        )
    assets = manifest.get("assets")
    if not isinstance(assets, list):
        return _failed(
            now=now,
            root=root,
            manifest_path=manifest_path,
            reasons=("desktop_policy_bundle_assets_invalid",),
        )

    reasons: list[str] = []
    evidence: list[str] = []
    for required in REQUIRED_POLICY_FILES:
        if not any(isinstance(item, dict) and item.get("path") == required for item in assets):
            reasons.append(f"required_policy_file_missing_from_manifest:{required}")
    for item in assets:
        if not isinstance(item, dict):
            reasons.append("desktop_policy_bundle_asset_invalid")
            continue
        relative = str(item.get("path", ""))
        expected_hash = str(item.get("sha256", ""))
        if not relative or ".." in Path(relative).parts:
            reasons.append("desktop_policy_bundle_asset_path_invalid")
            continue
        path = root / relative
        if not path.exists() or not path.is_file():
            reasons.append(f"desktop_policy_bundle_asset_missing:{relative}")
            continue
        observed_hash = _sha256_file(path)
        if observed_hash != expected_hash:
            reasons.append(f"desktop_policy_bundle_asset_hash_mismatch:{relative}")
            continue
        evidence.append(f"{relative}:{observed_hash}")

    if reasons:
        return _failed(
            now=now,
            root=root,
            manifest_path=manifest_path,
            reasons=tuple(reasons),
            policy_bundle_id=str(manifest.get("policy_bundle_id", "")),
            policy_commit_sha=str(manifest.get("policy_commit_sha", "")),
            evidence=tuple(evidence),
        )

    return DesktopPolicyBundlePreflightResult(
        passed=True,
        proof_level="active",
        checked_at=now,
        bundle_dir=str(root),
        manifest_path=str(manifest_path),
        policy_bundle_id=str(manifest["policy_bundle_id"]),
        policy_commit_sha=str(manifest["policy_commit_sha"]),
        active_infra_verified=True,
        opa_policy_tests_verified=False,
        production_ready=False,
        reasons=(
            "desktop_policy_bundle_integrity_verified",
            "desktop_policy_bundle_not_opa_production_proof",
        ),
        evidence=tuple(evidence),
    )


def _build_manifest(
    *,
    bundle_dir: Path,
    generated_at: datetime,
    opa_pin: dict[str, Any] | None = None,
) -> dict[str, Any]:
    asset_paths = _collect_source_policy_files(bundle_dir)
    assets = [
        {
            "path": relative.as_posix(),
            "sha256": _sha256_file(bundle_dir / relative),
            "size_bytes": (bundle_dir / relative).stat().st_size,
        }
        for relative in asset_paths
    ]
    asset_hash_material = "\n".join(f"{asset['path']}={asset['sha256']}" for asset in assets)
    bundle_hash = "sha256:" + hashlib.sha256(asset_hash_material.encode("utf-8")).hexdigest()
    return {
        "schema_version": "1.0",
        "bundle_type": "desktop_policy_runtime_bundle",
        "generated_at": generated_at.isoformat(),
        "policy_bundle_id": f"desktop_policy_bundle:{bundle_hash}",
        "policy_commit_sha": bundle_hash,
        "assets": assets,
        "supported_domains": list(SUPPORTED_POLICY_DOMAINS),
        "golden_corpus_path": GOLDEN_CORPUS_RELATIVE,
        "opa_pin": opa_pin,
        "opa_policy_tests_verified": False,
        "production_ready": False,
        "reasons": [
            "desktop_policy_bundle_is_local_integrity_artifact",
            "opa_policy_tests_required_for_production_readiness",
        ],
    }


def _load_opa_pin(opa_pin_path: str | Path | None) -> dict[str, Any] | None:
    if opa_pin_path:
        path = Path(opa_pin_path)
    else:
        path = Path(__file__).resolve().parents[3] / DEFAULT_OPA_PIN_PATH
        if not path.is_file():
            path = DEFAULT_OPA_PIN_PATH
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    sha256 = str(payload.get("sha256", ""))
    if len(sha256) != 64 or any(char not in "0123456789abcdef" for char in sha256.lower()):
        return None
    return {
        "tool": str(payload.get("tool", "opa")),
        "version": str(payload.get("version", "")),
        "platform": str(payload.get("platform", "")),
        "binary_filename": str(payload.get("binary_filename", "opa.exe")),
        "sha256": sha256.lower(),
        "license": str(payload.get("license", "")),
        "source_url": str(payload.get("source_url", "")),
    }


def _collect_source_policy_files(root: Path) -> list[Path]:
    required = [Path(relative) for relative in REQUIRED_POLICY_FILES]
    missing = [relative.as_posix() for relative in required if not (root / relative).is_file()]
    if missing:
        raise RuntimeError("missing required desktop policy files: " + ", ".join(missing))
    files = [
        *required,
        *sorted(Path("data") / path.name for path in (root / "data").glob("*.yaml")),
    ]
    return list(dict.fromkeys(files))


def _failed(  # noqa: PLR0913
    *,
    now: datetime,
    root: Path,
    manifest_path: Path,
    reasons: tuple[str, ...],
    policy_bundle_id: str = "",
    policy_commit_sha: str = "",
    evidence: tuple[str, ...] = (),
) -> DesktopPolicyBundlePreflightResult:
    return DesktopPolicyBundlePreflightResult(
        passed=False,
        proof_level="active_failed",
        checked_at=now,
        bundle_dir=str(root),
        manifest_path=str(manifest_path),
        policy_bundle_id=policy_bundle_id,
        policy_commit_sha=policy_commit_sha,
        active_infra_verified=False,
        opa_policy_tests_verified=False,
        production_ready=False,
        reasons=reasons,
        evidence=evidence,
    )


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
        raise ValueError("desktop policy bundle timestamp must be timezone-aware")
    return value.astimezone(UTC)
