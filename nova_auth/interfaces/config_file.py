from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

CONFIG_FILE_ENV = "NOVA_AUTH_CONFIG_FILE"

_CONFIG_KEY_MAP = {
    ("runtime", "mode"): "NOVA_AUTH_RUNTIME_MODE",
    ("runtime", "data_dir"): "NOVA_AUTH_DESKTOP_DATA_DIR",
    ("runtime", "dev_data_dir"): "NOVA_AUTH_DEV_DATA_DIR",
    ("runtime", "production_data_dir"): "NOVA_AUTH_PRODUCTION_DATA_DIR",
    ("service", "env"): "NOVA_AUTH_ENV",
    ("service", "name"): "NOVA_AUTH_SERVICE_NAME",
    ("service", "domain"): "NOVA_AUTH_DOMAIN",
    ("service", "enforcement_mode"): "NOVA_AUTH_ENFORCEMENT_MODE",
    ("persistence", "backend"): "NOVA_AUTH_PERSISTENCE_BACKEND",
    ("persistence", "database_url"): "DATABASE_URL",
    ("persistence", "sqlite_path"): "NOVA_AUTH_DESKTOP_SQLITE_PATH",
    ("policy", "engine"): "NOVA_AUTH_POLICY_ENGINE",
    ("policy", "opa_url"): "OPA_URL",
    ("policy", "bundle_dir"): "NOVA_AUTH_DESKTOP_POLICY_BUNDLE_DIR",
    ("database", "connect_timeout_seconds"): "NOVA_AUTH_DB_CONNECT_TIMEOUT_SECONDS",
    ("database", "statement_timeout_ms"): "NOVA_AUTH_DB_STATEMENT_TIMEOUT_MS",
    ("service_identity", "require"): "NOVA_AUTH_REQUIRE_SERVICE_IDENTITY",
    ("service_identity", "mode"): "NOVA_AUTH_SERVICE_IDENTITY_MODE",
    ("service_identity", "secret"): "NOVA_AUTH_SERVICE_IDENTITY_SECRET",
    ("service_identity", "allowed_service_ids"): "NOVA_AUTH_ALLOWED_SERVICE_IDS",
    ("service_identity", "max_skew_seconds"): "NOVA_AUTH_SERVICE_IDENTITY_MAX_SKEW_SECONDS",
    ("service_identity", "mtls_client_cert_header"): "NOVA_AUTH_MTLS_CLIENT_CERT_HEADER",
    ("service_identity", "workload_identity_header"): "NOVA_AUTH_WORKLOAD_IDENTITY_HEADER",
    ("service_identity", "trusted_proxy_header"): "NOVA_AUTH_TRUSTED_IDENTITY_PROXY_HEADER",
    ("service_identity", "trusted_proxy_value"): "NOVA_AUTH_TRUSTED_IDENTITY_PROXY_VALUE",
    ("service_identity", "spiffe_allowed_ids"): "NOVA_AUTH_SPIFFE_ALLOWED_IDS",
    ("preflight", "trusted_ci_public_key_path"): "NOVA_AUTH_TRUSTED_CI_PUBLIC_KEY_PATH",
    ("preflight", "policy_test_proof_path"): "NOVA_AUTH_POLICY_TEST_PROOF_PATH",
    ("preflight", "database_proof_path"): "NOVA_AUTH_DATABASE_PROOF_PATH",
    ("preflight", "network_policy_proof_path"): "NOVA_AUTH_NETWORK_POLICY_PROOF_PATH",
    ("preflight", "service_identity_proof_path"): "NOVA_AUTH_SERVICE_IDENTITY_PROOF_PATH",
    ("preflight", "siem_proof_path"): "NOVA_AUTH_SIEM_PROOF_PATH",
    ("preflight", "data_trust_proof_path"): "NOVA_AUTH_DATA_TRUST_PROOF_PATH",
    ("preflight", "artifact_max_age_seconds"): "NOVA_AUTH_PREFLIGHT_ARTIFACT_MAX_AGE_SECONDS",
    ("observability", "backend"): "NOVA_AUTH_OBSERVABILITY_BACKEND",
    ("observability", "export_dir"): "NOVA_AUTH_OBSERVABILITY_EXPORT_DIR",
    ("observability", "otlp_endpoint"): "NOVA_AUTH_OTLP_ENDPOINT",
    ("data_trust", "semantic_backend"): "NOVA_AUTH_SEMANTIC_BACKEND",
    ("data_trust", "dbt_manifest_path"): "NOVA_AUTH_DBT_MANIFEST_PATH",
    ("data_trust", "dbt_semantic_manifest_path"): "NOVA_AUTH_DBT_SEMANTIC_MANIFEST_PATH",
    ("data_trust", "data_quality_backend"): "NOVA_AUTH_DATA_QUALITY_BACKEND",
    ("data_trust", "gx_root"): "NOVA_AUTH_GX_ROOT",
    ("data_trust", "lineage_backend"): "NOVA_AUTH_LINEAGE_BACKEND",
    ("data_trust", "openlineage_events_path"): "NOVA_AUTH_OPENLINEAGE_EVENTS_PATH",
    ("ai", "llm_backend"): "NOVA_AUTH_LLM_BACKEND",
    ("ai", "llm_base_url"): "NOVA_AUTH_LLM_BASE_URL",
    ("ai", "slm_backend"): "NOVA_AUTH_SLM_BACKEND",
    ("ai", "slm_manifest_path"): "NOVA_AUTH_SLM_MANIFEST_PATH",
    ("ai", "authorization_enabled"): "NOVA_AUTH_AI_AUTHORIZATION_ENABLED",
}


def load_config_file_values(path: str | Path) -> dict[str, str]:
    config_path = Path(path).expanduser()
    if not config_path.exists():
        raise RuntimeError(f"NOVA-AUTH config file does not exist: {config_path}")
    try:
        with config_path.open("rb") as handle:
            raw = tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        raise RuntimeError(f"invalid NOVA-AUTH config TOML: {config_path}") from exc

    if not isinstance(raw, dict):
        raise RuntimeError("NOVA-AUTH config root must be a TOML table")

    values: dict[str, str] = {}
    for section, section_values in raw.items():
        if not isinstance(section, str) or not isinstance(section_values, dict):
            raise RuntimeError(f"NOVA-AUTH config section {section!r} must be a table")
        for key, value in section_values.items():
            env_name = _CONFIG_KEY_MAP.get((section, key))
            if env_name is None:
                raise RuntimeError(f"unknown NOVA-AUTH config key: {section}.{key}")
            values[env_name] = _stringify_value(section, key, value)
    return values


def _stringify_value(section: str, key: str, value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return value
    if isinstance(value, list) and (section, key) in {
        ("service_identity", "allowed_service_ids"),
        ("service_identity", "spiffe_allowed_ids"),
    }:
        if not all(isinstance(item, str) and item.strip() for item in value):
            raise RuntimeError(
                "service_identity.allowed_service_ids must be a non-empty string list"
            )
        return ",".join(item.strip() for item in value)
    raise RuntimeError(f"invalid value type for NOVA-AUTH config key: {section}.{key}")
