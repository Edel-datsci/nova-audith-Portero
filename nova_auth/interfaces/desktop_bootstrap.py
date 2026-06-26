from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path

from nova_auth.adapters.ai.embedded_slm_manifest import verify_embedded_slm_assets
from nova_auth.adapters.security.desktop_policy_bundle import install_desktop_policy_bundle
from nova_auth.interfaces.runtime_paths import (
    RuntimePaths,
    ensure_runtime_dirs,
    resolve_runtime_paths,
)


@dataclass(frozen=True)
class DesktopBootstrapResult:
    runtime_paths: RuntimePaths
    config_created: bool
    config_file: Path
    policy_bundle_installed: bool
    policy_bundle_manifest: Path
    slm_manifest_path: Path
    slm_assets_verified: bool
    launcher_environment: dict[str, str]
    production_ready: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "runtime_mode": "desktop_local",
            "data_dir": str(self.runtime_paths.data_dir),
            "sqlite_database_file": str(self.runtime_paths.sqlite_db_file),
            "policy_bundle_dir": str(self.runtime_paths.policy_bundle_dir),
            "policy_bundle_manifest": str(self.policy_bundle_manifest),
            "policy_bundle_installed": self.policy_bundle_installed,
            "slm_manifest_path": str(self.slm_manifest_path),
            "slm_assets_verified": self.slm_assets_verified,
            "config_file": str(self.config_file),
            "config_created": self.config_created,
            "launcher_environment": dict(self.launcher_environment),
            "production_ready": self.production_ready,
            "reasons": list(self.reasons),
        }


def default_desktop_config(*, data_dir: Path, slm_manifest_path: Path) -> str:
    escaped_data_dir = data_dir.as_posix()
    escaped_slm_manifest_path = slm_manifest_path.as_posix()
    return f"""# NOVA-AUTH desktop local configuration.
# This file configures a portable workstation runtime, not production readiness.

[runtime]
mode = "desktop_local"
data_dir = "{escaped_data_dir}"

[service]
env = "desktop"
name = "nova-auth"
domain = "internal_bi_reporting_ops_sales"
enforcement_mode = "deny"

[persistence]
backend = "desktop_sqlite"
database_url = ""
sqlite_path = "{(data_dir / "data" / "nova-auth.sqlite3").as_posix()}"

[policy]
engine = "python"
opa_url = ""
bundle_dir = "{(data_dir / "policy_bundle").as_posix()}"

[database]
connect_timeout_seconds = 5
statement_timeout_ms = 5000

[service_identity]
require = false
mode = "none"
secret = ""
allowed_service_ids = ["nova-auth-pep", "nova-auth-api"]
max_skew_seconds = 300
mtls_client_cert_header = "x-forwarded-client-cert"
workload_identity_header = "x-nova-workload-identity"
trusted_proxy_header = ""
trusted_proxy_value = ""
spiffe_allowed_ids = []

[preflight]
trusted_ci_public_key_path = ""
policy_test_proof_path = ""
database_proof_path = ""
network_policy_proof_path = ""
service_identity_proof_path = ""
siem_proof_path = ""
data_trust_proof_path = ""
artifact_max_age_seconds = 86400

[observability]
backend = "local_jsonl"
export_dir = "{(data_dir / "logs" / "observability").as_posix()}"
otlp_endpoint = ""

[data_trust]
semantic_backend = "mock"
dbt_manifest_path = ""
dbt_semantic_manifest_path = ""
data_quality_backend = "mock"
gx_root = ""
lineage_backend = "mock"
openlineage_events_path = ""

[ai]
slm_backend = "local_cpu"
slm_manifest_path = "{escaped_slm_manifest_path}"
llm_backend = "disabled"
llm_base_url = ""
authorization_enabled = false
"""


def bootstrap_desktop_runtime(
    *,
    data_dir: str | None = None,
    overwrite_config: bool = False,
    policy_source_dir: str | None = "policies",
    install_policy_bundle: bool = True,
    slm_manifest_path: str | Path = "models/slm/manifest.json",
) -> DesktopBootstrapResult:
    paths = resolve_runtime_paths(runtime_mode="desktop_local", data_dir=data_dir)
    ensure_runtime_dirs(paths)
    resolved_slm_manifest_path = Path(slm_manifest_path).expanduser().resolve()
    slm_verification = verify_embedded_slm_assets(resolved_slm_manifest_path)
    if not slm_verification.passed:
        raise RuntimeError(
            "desktop embedded SLM assets not verified: " + ", ".join(slm_verification.reasons)
        )

    config_created = False
    if overwrite_config or not paths.config_file.exists():
        paths.config_file.write_text(
            default_desktop_config(
                data_dir=paths.data_dir,
                slm_manifest_path=resolved_slm_manifest_path,
            ),
            encoding="utf-8",
        )
        config_created = True

    policy_bundle_installed = False
    if install_policy_bundle and policy_source_dir is not None:
        install_desktop_policy_bundle(
            source_dir=policy_source_dir,
            bundle_dir=paths.policy_bundle_dir,
        )
        policy_bundle_installed = True

    launcher_environment = {
        "NOVA_AUTH_RUNTIME_MODE": "desktop_local",
        "NOVA_AUTH_DESKTOP_DATA_DIR": str(paths.data_dir),
        "NOVA_AUTH_CONFIG_FILE": str(paths.config_file),
        "NOVA_AUTH_SLM_MANIFEST_PATH": str(resolved_slm_manifest_path),
    }
    return DesktopBootstrapResult(
        runtime_paths=paths,
        config_created=config_created,
        config_file=paths.config_file,
        policy_bundle_installed=policy_bundle_installed,
        policy_bundle_manifest=paths.policy_bundle_dir / "desktop_policy_bundle_manifest.json",
        slm_manifest_path=resolved_slm_manifest_path,
        slm_assets_verified=slm_verification.passed,
        launcher_environment=launcher_environment,
        production_ready=False,
        reasons=(
            "desktop_runtime_is_not_production_readiness",
            "desktop_embedded_slm_assets_verified",
        ),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bootstrap NOVA-AUTH desktop runtime files.")
    parser.add_argument("--data-dir", default=None, help="Desktop runtime data directory.")
    parser.add_argument(
        "--overwrite-config",
        action="store_true",
        help="Rewrite nova-auth.toml if it already exists.",
    )
    parser.add_argument(
        "--policy-source-dir",
        default="policies",
        help="Directory containing Rego and policy data files to bundle.",
    )
    parser.add_argument(
        "--skip-policy-bundle",
        action="store_true",
        help="Do not install the desktop policy bundle.",
    )
    parser.add_argument(
        "--slm-manifest",
        default="models/slm/manifest.json",
        help="Embedded SLM manifest to configure and verify.",
    )
    args = parser.parse_args(argv)
    result = bootstrap_desktop_runtime(
        data_dir=args.data_dir,
        overwrite_config=args.overwrite_config,
        policy_source_dir=args.policy_source_dir,
        install_policy_bundle=not args.skip_policy_bundle,
        slm_manifest_path=args.slm_manifest,
    )
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
