from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nova_auth.adapters.ai.embedded_slm_manifest import (
    EmbeddedSLMManifest,
    load_embedded_slm_manifest,
    verify_embedded_slm_assets,
)

EMBEDDED_SLM_MANIFEST_PATH = "models/slm/manifest.json"

REQUIRED_ASSETS = (
    "policies/nova_auth.rego",
    "policies/nova_auth_test.rego",
    "alembic.ini",
    "scripts/run_desktop_package_smoke.py",
    "scripts/run_embedded_slm_smoke.py",
    "nova_auth/adapters/persistence/migrations/env.py",
    "nova_auth/adapters/persistence/migrations/versions/0001_initial_schema.py",
    "nova_auth/adapters/ai/embedded_slm.py",
    "nova_auth/adapters/ai/embedded_slm_manifest.py",
    EMBEDDED_SLM_MANIFEST_PATH,
)

OPTIONAL_ASSET_GLOBS = (
    "policies/data/*.yaml",
)

EXCLUDED_PATHS = (
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".hypothesis",
    "__pycache__",
    ".secrets",
    "artifacts/preflight",
    "docs/upgrade_evidence",
)


@dataclass(frozen=True)
class DesktopPackagingManifest:
    payload: dict[str, object]

    def write_json(self, output_path: str | Path) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return path


def build_desktop_packaging_manifest(*, project_root: str | Path = ".") -> DesktopPackagingManifest:
    root = Path(project_root).resolve()
    embedded_slm = _embedded_slm_package_summary(root)
    assets = _collect_assets(root, embedded_slm_manifest=embedded_slm["manifest"])
    payload: dict[str, object] = {
        "schema_version": "1.0",
        "target": "nova_auth_desktop_runtime",
        "generated_at": datetime.now(UTC).isoformat(),
        "entrypoints": {
            "desktop_bootstrap": "nova_auth.interfaces.desktop_bootstrap:main",
            "desktop_launcher": "nova_auth.interfaces.desktop_launcher:main",
            "desktop_smoke": "nova_auth.interfaces.desktop_smoke:main",
            "api_app": "nova_auth.interfaces.http.main:app",
        },
        "runtime": {
            "mode": "desktop_local",
            "config_file_name": "nova-auth.toml",
            "required_launcher_env": [
                "NOVA_AUTH_RUNTIME_MODE",
                "NOVA_AUTH_DESKTOP_DATA_DIR",
                "NOVA_AUTH_CONFIG_FILE",
            ],
        },
        "assets": assets,
        "embedded_slm": embedded_slm["payload"],
        "policy_runtime_bundle": {
            "bundle_dir_name": "policy_bundle",
            "manifest_name": "desktop_policy_bundle_manifest.json",
            "integrity_checked_at_startup": True,
            "opa_policy_tests_verified": False,
            "production_ready": False,
        },
        "excluded_paths": list(EXCLUDED_PATHS),
        "requires_docker": False,
        "requires_host_postgres": False,
        "requires_host_opa": False,
        "requires_local_gpu": False,
        "production_ready": False,
        "reasons": [
            "desktop_packaging_manifest_is_not_production_readiness",
            "production_controls_still_require_active_or_signed_proofs",
        ],
    }
    return DesktopPackagingManifest(payload)


def _collect_assets(
    root: Path,
    *,
    embedded_slm_manifest: EmbeddedSLMManifest,
) -> list[dict[str, object]]:
    asset_paths = [root / relative for relative in REQUIRED_ASSETS]
    asset_paths.extend(root / "models" / "slm" / asset.path for asset in embedded_slm_manifest.assets)
    for pattern in OPTIONAL_ASSET_GLOBS:
        asset_paths.extend(sorted(root.glob(pattern)))

    assets: list[dict[str, object]] = []
    seen: set[Path] = set()
    missing: list[str] = []
    for path in asset_paths:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if not resolved.exists():
            missing.append(str(resolved.relative_to(root)))
            continue
        if not resolved.is_file():
            continue
        assets.append(
            {
                "path": resolved.relative_to(root).as_posix(),
                "sha256": _sha256_file(resolved),
                "size_bytes": resolved.stat().st_size,
            }
        )
    if missing:
        raise RuntimeError("missing required desktop packaging assets: " + ", ".join(missing))
    return sorted(assets, key=lambda item: str(item["path"]))


def _embedded_slm_package_summary(root: Path) -> dict[str, Any]:
    manifest_path = root / EMBEDDED_SLM_MANIFEST_PATH
    verification = verify_embedded_slm_assets(manifest_path)
    if not verification.passed:
        raise RuntimeError(
            "embedded SLM assets are not package-ready: " + ", ".join(verification.reasons)
        )
    manifest = load_embedded_slm_manifest(manifest_path)
    assets = []
    for asset in manifest.assets:
        full_path = manifest.root_dir / asset.path
        assets.append(
            {
                "path": full_path.resolve().relative_to(root).as_posix(),
                "role": asset.role,
                "sha256": asset.sha256,
                "size_bytes": asset.size_bytes,
            }
        )
    return {
        "manifest": manifest,
        "payload": {
            "manifest_path": EMBEDDED_SLM_MANIFEST_PATH,
            "model_id": manifest.model_id,
            "provider": manifest.provider,
            "model_format": manifest.model_format,
            "runtime": manifest.runtime,
            "license_id": manifest.license_id,
            "proposal_only": manifest.proposal_only,
            "production_authority": manifest.production_authority,
            "runtime_download_allowed": manifest.runtime_download_allowed,
            "external_network_required": manifest.external_network_required,
            "assets_verified": verification.assets_verified,
            "model_format_probe_verified": verification.model_format_probe_verified,
            "runtime_smoke_required": True,
            "production_ready": False,
            "assets": assets,
            "reasons": list(verification.reasons),
        },
    }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create NOVA-AUTH desktop packaging manifest.")
    parser.add_argument("--project-root", default=".", help="Repository root to inspect.")
    parser.add_argument(
        "--output",
        default="build/desktop/packaging_manifest.json",
        help="Manifest output path.",
    )
    args = parser.parse_args(argv)
    manifest = build_desktop_packaging_manifest(project_root=args.project_root)
    output_path = manifest.write_json(args.output)
    print(
        json.dumps(
            {"manifest": str(output_path), "asset_count": len(manifest.payload["assets"])},
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
