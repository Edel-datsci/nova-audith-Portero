from __future__ import annotations

import os
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from nova_auth.interfaces.config_file import CONFIG_FILE_ENV, load_config_file_values
from nova_auth.interfaces.runtime_paths import RuntimePaths, resolve_runtime_paths


class EnforcementMode(StrEnum):
    OBSERVE = "observe"
    WARN = "warn"
    DENY = "deny"


class RuntimeMode(StrEnum):
    DEV = "dev"
    DESKTOP_LOCAL = "desktop_local"
    PRODUCTION = "production"


PersistenceBackend = Literal["memory", "desktop_sqlite", "postgres"]
PolicyEngineBackend = Literal["python", "opa_http"]
ServiceIdentityMode = Literal["none", "hmac_shared_secret", "mtls_cert", "spiffe", "mesh"]
LLMBackend = Literal["disabled", "local_gpu_http", "vllm_openai"]
SLMBackend = Literal["disabled", "local_cpu", "onnx", "transformers", "ollama"]
ObservabilityBackend = Literal["disabled", "local_jsonl", "otlp"]
SemanticBackend = Literal["mock", "dbt_manifest"]
DataQualityBackend = Literal["mock", "great_expectations"]
LineageBackend = Literal["mock", "openlineage_file"]


@dataclass(frozen=True)
class Settings:
    runtime_mode: RuntimeMode
    env: str
    service_name: str
    domain: str
    database_url: str
    desktop_sqlite_path: str
    opa_url: str
    desktop_policy_bundle_dir: str
    enforcement_mode: EnforcementMode
    db_available: bool
    persistence_backend: PersistenceBackend
    policy_engine_backend: PolicyEngineBackend
    db_connect_timeout_seconds: int
    db_statement_timeout_ms: int
    require_service_identity: bool
    service_identity_mode: ServiceIdentityMode
    service_identity_secret: str
    allowed_service_ids: tuple[str, ...]
    service_identity_max_skew_seconds: int
    mtls_client_cert_header: str
    workload_identity_header: str
    trusted_identity_proxy_header: str
    trusted_identity_proxy_value: str
    spiffe_allowed_ids: tuple[str, ...]
    network_policy_enforced: bool
    opa_policy_tests_passed: bool
    trusted_ci_public_key_path: str
    policy_test_proof_path: str
    database_proof_path: str
    network_policy_proof_path: str
    service_identity_proof_path: str
    siem_proof_path: str
    data_trust_proof_path: str
    preflight_artifact_max_age_seconds: int
    runtime_paths: RuntimePaths
    observability_backend: ObservabilityBackend
    observability_export_dir: str
    otlp_endpoint: str
    semantic_backend: SemanticBackend
    dbt_manifest_path: str
    dbt_semantic_manifest_path: str
    data_quality_backend: DataQualityBackend
    gx_root: str
    lineage_backend: LineageBackend
    openlineage_events_path: str
    llm_backend: LLMBackend
    llm_base_url: str
    slm_backend: SLMBackend
    slm_manifest_path: str
    ai_authorization_allowed: bool
    config_file_path: str


REQUIRED_ENV = (
    "NOVA_AUTH_ENV",
    "NOVA_AUTH_SERVICE_NAME",
    "NOVA_AUTH_DOMAIN",
    "DATABASE_URL",
    "OPA_URL",
    "NOVA_AUTH_ENFORCEMENT_MODE",
)


def parse_bool(value: str | None, *, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def _lookup(name: str, config_values: dict[str, str], default: str = "") -> str:
    env_value = os.getenv(name)
    if env_value is not None:
        return env_value
    return config_values.get(name, default)


def _has_explicit_value(name: str, config_values: dict[str, str]) -> bool:
    return bool(_lookup(name, config_values, "").strip())


def _parse_choice(
    name: str,
    *,
    default: str,
    allowed: set[str],
    config_values: dict[str, str],
) -> str:
    raw = _lookup(name, config_values, default).strip().lower()
    if raw not in allowed:
        raise RuntimeError(f"invalid {name}; allowed: {', '.join(sorted(allowed))}")
    return raw


def _config_file_path_from_env() -> str:
    explicit = os.getenv(CONFIG_FILE_ENV, "").strip()
    if explicit:
        return explicit
    runtime_mode = os.getenv("NOVA_AUTH_RUNTIME_MODE", "").strip().lower()
    desktop_data_dir = os.getenv("NOVA_AUTH_DESKTOP_DATA_DIR", "").strip()
    if runtime_mode == RuntimeMode.DESKTOP_LOCAL.value or desktop_data_dir:
        candidate = resolve_runtime_paths(
            runtime_mode=RuntimeMode.DESKTOP_LOCAL.value,
            data_dir=desktop_data_dir or None,
        ).config_file
        if candidate.exists():
            return str(candidate)
    return ""


def load_settings(*, strict: bool = True) -> Settings:  # noqa: PLR0912, PLR0915
    config_file_path = _config_file_path_from_env()
    config_values = load_config_file_values(config_file_path) if config_file_path else {}

    missing = [key for key in REQUIRED_ENV if not _has_explicit_value(key, config_values)]
    if missing and strict:
        raise RuntimeError(f"missing required environment variables: {', '.join(missing)}")

    runtime_mode_raw = _lookup("NOVA_AUTH_RUNTIME_MODE", config_values, "dev").strip().lower()
    try:
        runtime_mode = RuntimeMode(runtime_mode_raw)
    except ValueError as exc:
        allowed = ", ".join(m.value for m in RuntimeMode)
        raise RuntimeError(
            f"invalid NOVA_AUTH_RUNTIME_MODE={runtime_mode_raw!r}; allowed: {allowed}"
        ) from exc

    mode_raw = _lookup("NOVA_AUTH_ENFORCEMENT_MODE", config_values, "deny").strip().lower()
    try:
        mode = EnforcementMode(mode_raw)
    except ValueError as exc:
        allowed = ", ".join(m.value for m in EnforcementMode)
        raise RuntimeError(
            f"invalid NOVA_AUTH_ENFORCEMENT_MODE={mode_raw!r}; allowed: {allowed}"
        ) from exc

    persistence_default = (
        "desktop_sqlite" if runtime_mode is RuntimeMode.DESKTOP_LOCAL else "memory"
    )
    persistence_backend_raw = _parse_choice(
        "NOVA_AUTH_PERSISTENCE_BACKEND",
        default=persistence_default,
        allowed={"memory", "desktop_sqlite", "postgres"},
        config_values=config_values,
    )
    policy_engine_backend_raw = _parse_choice(
        "NOVA_AUTH_POLICY_ENGINE",
        default="python",
        allowed={"python", "opa_http"},
        config_values=config_values,
    )
    llm_backend_raw = _parse_choice(
        "NOVA_AUTH_LLM_BACKEND",
        default="disabled",
        allowed={"disabled", "local_gpu_http", "vllm_openai"},
        config_values=config_values,
    )
    slm_backend_raw = _parse_choice(
        "NOVA_AUTH_SLM_BACKEND",
        default="disabled",
        allowed={"disabled", "local_cpu", "onnx", "transformers", "ollama"},
        config_values=config_values,
    )
    observability_backend_raw = _parse_choice(
        "NOVA_AUTH_OBSERVABILITY_BACKEND",
        default="disabled",
        allowed={"disabled", "local_jsonl", "otlp"},
        config_values=config_values,
    )
    semantic_backend_raw = _parse_choice(
        "NOVA_AUTH_SEMANTIC_BACKEND",
        default="mock",
        allowed={"mock", "dbt_manifest"},
        config_values=config_values,
    )
    data_quality_backend_raw = _parse_choice(
        "NOVA_AUTH_DATA_QUALITY_BACKEND",
        default="mock",
        allowed={"mock", "great_expectations"},
        config_values=config_values,
    )
    lineage_backend_raw = _parse_choice(
        "NOVA_AUTH_LINEAGE_BACKEND",
        default="mock",
        allowed={"mock", "openlineage_file"},
        config_values=config_values,
    )
    llm_base_url = _lookup("NOVA_AUTH_LLM_BASE_URL", config_values, "").strip()
    slm_manifest_path = _lookup(
        "NOVA_AUTH_SLM_MANIFEST_PATH",
        config_values,
        "models/slm/manifest.json",
    ).strip()
    if llm_backend_raw in {"local_gpu_http", "vllm_openai"} and not llm_base_url:
        raise RuntimeError(
            f"NOVA_AUTH_LLM_BACKEND={llm_backend_raw} requires NOVA_AUTH_LLM_BASE_URL"
        )
    if slm_backend_raw == "local_cpu" and not slm_manifest_path:
        raise RuntimeError("NOVA_AUTH_SLM_BACKEND=local_cpu requires NOVA_AUTH_SLM_MANIFEST_PATH")
    otlp_endpoint = _lookup("NOVA_AUTH_OTLP_ENDPOINT", config_values, "").strip()
    if observability_backend_raw == "otlp" and not otlp_endpoint:
        raise RuntimeError("NOVA_AUTH_OBSERVABILITY_BACKEND=otlp requires NOVA_AUTH_OTLP_ENDPOINT")
    if parse_bool(_lookup("NOVA_AUTH_AI_AUTHORIZATION_ENABLED", config_values, ""), default=False):
        raise RuntimeError(
            "NOVA_AUTH_AI_AUTHORIZATION_ENABLED is forbidden; AI may propose but never authorize"
        )

    db_connect_timeout_raw = _lookup("NOVA_AUTH_DB_CONNECT_TIMEOUT_SECONDS", config_values, "5")
    try:
        db_connect_timeout = int(db_connect_timeout_raw)
    except ValueError as exc:
        raise RuntimeError("NOVA_AUTH_DB_CONNECT_TIMEOUT_SECONDS must be an integer") from exc
    if db_connect_timeout < 1:
        raise RuntimeError("NOVA_AUTH_DB_CONNECT_TIMEOUT_SECONDS must be positive")
    db_statement_timeout_raw = _lookup("NOVA_AUTH_DB_STATEMENT_TIMEOUT_MS", config_values, "5000")
    try:
        db_statement_timeout = int(db_statement_timeout_raw)
    except ValueError as exc:
        raise RuntimeError("NOVA_AUTH_DB_STATEMENT_TIMEOUT_MS must be an integer") from exc
    if db_statement_timeout < 100:
        raise RuntimeError("NOVA_AUTH_DB_STATEMENT_TIMEOUT_MS must be at least 100")
    allowed_service_ids = tuple(
        item.strip()
        for item in _lookup(
            "NOVA_AUTH_ALLOWED_SERVICE_IDS",
            config_values,
            "nova-auth-pep,nova-auth-api",
        ).split(",")
        if item.strip()
    )
    max_skew_raw = _lookup("NOVA_AUTH_SERVICE_IDENTITY_MAX_SKEW_SECONDS", config_values, "300")
    try:
        max_skew = int(max_skew_raw)
    except ValueError as exc:
        raise RuntimeError(
            "NOVA_AUTH_SERVICE_IDENTITY_MAX_SKEW_SECONDS must be an integer"
        ) from exc
    if max_skew < 1:
        raise RuntimeError("NOVA_AUTH_SERVICE_IDENTITY_MAX_SKEW_SECONDS must be positive")
    require_service_identity = parse_bool(
        _lookup("NOVA_AUTH_REQUIRE_SERVICE_IDENTITY", config_values, ""),
        default=False,
    )
    service_identity_mode_default = "hmac_shared_secret" if require_service_identity else "none"
    service_identity_mode_raw = _parse_choice(
        "NOVA_AUTH_SERVICE_IDENTITY_MODE",
        default=service_identity_mode_default,
        allowed={"none", "hmac_shared_secret", "mtls_cert", "spiffe", "mesh"},
        config_values=config_values,
    )
    if require_service_identity and service_identity_mode_raw == "none":
        raise RuntimeError(
            "NOVA_AUTH_REQUIRE_SERVICE_IDENTITY=true requires "
            "NOVA_AUTH_SERVICE_IDENTITY_MODE != none"
        )
    spiffe_allowed_ids = tuple(
        item.strip()
        for item in _lookup("NOVA_AUTH_SPIFFE_ALLOWED_IDS", config_values, "").split(",")
        if item.strip()
    )
    artifact_max_age_raw = _lookup(
        "NOVA_AUTH_PREFLIGHT_ARTIFACT_MAX_AGE_SECONDS",
        config_values,
        "86400",
    )
    try:
        artifact_max_age = int(artifact_max_age_raw)
    except ValueError as exc:
        raise RuntimeError(
            "NOVA_AUTH_PREFLIGHT_ARTIFACT_MAX_AGE_SECONDS must be an integer"
        ) from exc
    if artifact_max_age < 1:
        raise RuntimeError("NOVA_AUTH_PREFLIGHT_ARTIFACT_MAX_AGE_SECONDS must be positive")

    database_url = _lookup("DATABASE_URL", config_values, "")
    desktop_sqlite_path_raw = _lookup("NOVA_AUTH_DESKTOP_SQLITE_PATH", config_values, "").strip()
    opa_url = _lookup("OPA_URL", config_values, "")
    if runtime_mode is RuntimeMode.PRODUCTION:
        errors: list[str] = []
        if persistence_backend_raw != "postgres":
            errors.append("production runtime requires NOVA_AUTH_PERSISTENCE_BACKEND=postgres")
        if not database_url:
            errors.append("production runtime requires DATABASE_URL")
        if policy_engine_backend_raw != "opa_http":
            errors.append("production runtime requires NOVA_AUTH_POLICY_ENGINE=opa_http")
        if not opa_url:
            errors.append("production runtime requires OPA_URL")
        if not require_service_identity:
            errors.append("production runtime requires NOVA_AUTH_REQUIRE_SERVICE_IDENTITY=true")
        if service_identity_mode_raw == "none":
            errors.append("production runtime requires service identity mode not none")
        if errors:
            raise RuntimeError("invalid production runtime configuration: " + "; ".join(errors))
    runtime_paths = resolve_runtime_paths(
        runtime_mode=runtime_mode.value,
        data_dir=_lookup("NOVA_AUTH_DESKTOP_DATA_DIR", config_values, "")
        if runtime_mode is RuntimeMode.DESKTOP_LOCAL
        else None,
    )
    desktop_sqlite_path = desktop_sqlite_path_raw or str(runtime_paths.sqlite_db_file)
    desktop_policy_bundle_dir = _lookup(
        "NOVA_AUTH_DESKTOP_POLICY_BUNDLE_DIR",
        config_values,
        str(runtime_paths.policy_bundle_dir),
    ).strip()
    observability_export_dir = _lookup(
        "NOVA_AUTH_OBSERVABILITY_EXPORT_DIR",
        config_values,
        str(runtime_paths.logs_dir / "observability"),
    ).strip()
    dbt_manifest_path = _lookup(
        "NOVA_AUTH_DBT_MANIFEST_PATH",
        config_values,
        "",
    ).strip()
    dbt_semantic_manifest_path = _lookup(
        "NOVA_AUTH_DBT_SEMANTIC_MANIFEST_PATH",
        config_values,
        "",
    ).strip()
    if semantic_backend_raw == "dbt_manifest" and not (
        dbt_manifest_path or dbt_semantic_manifest_path
    ):
        raise RuntimeError(
            "NOVA_AUTH_SEMANTIC_BACKEND=dbt_manifest requires "
            "NOVA_AUTH_DBT_MANIFEST_PATH or NOVA_AUTH_DBT_SEMANTIC_MANIFEST_PATH"
        )
    gx_root = _lookup("NOVA_AUTH_GX_ROOT", config_values, "").strip()
    if data_quality_backend_raw == "great_expectations" and not gx_root:
        raise RuntimeError(
            "NOVA_AUTH_DATA_QUALITY_BACKEND=great_expectations requires NOVA_AUTH_GX_ROOT"
        )
    openlineage_events_path = _lookup(
        "NOVA_AUTH_OPENLINEAGE_EVENTS_PATH",
        config_values,
        "",
    ).strip()
    if lineage_backend_raw == "openlineage_file" and not openlineage_events_path:
        raise RuntimeError(
            "NOVA_AUTH_LINEAGE_BACKEND=openlineage_file requires "
            "NOVA_AUTH_OPENLINEAGE_EVENTS_PATH"
        )

    return Settings(
        runtime_mode=runtime_mode,
        env=_lookup("NOVA_AUTH_ENV", config_values, "dev"),
        service_name=_lookup("NOVA_AUTH_SERVICE_NAME", config_values, "nova-auth"),
        domain=_lookup("NOVA_AUTH_DOMAIN", config_values, "internal_bi_reporting_ops_sales"),
        database_url=database_url,
        desktop_sqlite_path=desktop_sqlite_path,
        opa_url=opa_url,
        desktop_policy_bundle_dir=desktop_policy_bundle_dir,
        enforcement_mode=mode,
        db_available=parse_bool(
            _lookup("NOVA_AUTH_DB_AVAILABLE", config_values, ""),
            default=False,
        ),
        persistence_backend=persistence_backend_raw,  # type: ignore[arg-type]
        policy_engine_backend=policy_engine_backend_raw,  # type: ignore[arg-type]
        db_connect_timeout_seconds=db_connect_timeout,
        db_statement_timeout_ms=db_statement_timeout,
        require_service_identity=require_service_identity,
        service_identity_mode=service_identity_mode_raw,  # type: ignore[arg-type]
        service_identity_secret=_lookup("NOVA_AUTH_SERVICE_IDENTITY_SECRET", config_values, ""),
        allowed_service_ids=allowed_service_ids,
        service_identity_max_skew_seconds=max_skew,
        mtls_client_cert_header=_lookup(
            "NOVA_AUTH_MTLS_CLIENT_CERT_HEADER",
            config_values,
            "x-forwarded-client-cert",
        ),
        workload_identity_header=_lookup(
            "NOVA_AUTH_WORKLOAD_IDENTITY_HEADER",
            config_values,
            "x-nova-workload-identity",
        ),
        trusted_identity_proxy_header=_lookup(
            "NOVA_AUTH_TRUSTED_IDENTITY_PROXY_HEADER",
            config_values,
            "",
        ),
        trusted_identity_proxy_value=_lookup(
            "NOVA_AUTH_TRUSTED_IDENTITY_PROXY_VALUE",
            config_values,
            "",
        ),
        spiffe_allowed_ids=spiffe_allowed_ids,
        network_policy_enforced=parse_bool(
            _lookup("NOVA_AUTH_NETWORK_POLICY_ENFORCED", config_values, ""),
            default=False,
        ),
        opa_policy_tests_passed=parse_bool(
            _lookup("NOVA_AUTH_OPA_POLICY_TESTS_PASSED", config_values, ""),
            default=False,
        ),
        trusted_ci_public_key_path=_lookup(
            "NOVA_AUTH_TRUSTED_CI_PUBLIC_KEY_PATH",
            config_values,
            "",
        ),
        policy_test_proof_path=_lookup("NOVA_AUTH_POLICY_TEST_PROOF_PATH", config_values, ""),
        database_proof_path=_lookup("NOVA_AUTH_DATABASE_PROOF_PATH", config_values, ""),
        network_policy_proof_path=_lookup("NOVA_AUTH_NETWORK_POLICY_PROOF_PATH", config_values, ""),
        service_identity_proof_path=_lookup(
            "NOVA_AUTH_SERVICE_IDENTITY_PROOF_PATH",
            config_values,
            "",
        ),
        siem_proof_path=_lookup("NOVA_AUTH_SIEM_PROOF_PATH", config_values, ""),
        data_trust_proof_path=_lookup("NOVA_AUTH_DATA_TRUST_PROOF_PATH", config_values, ""),
        preflight_artifact_max_age_seconds=artifact_max_age,
        runtime_paths=runtime_paths,
        observability_backend=observability_backend_raw,  # type: ignore[arg-type]
        observability_export_dir=observability_export_dir,
        otlp_endpoint=otlp_endpoint,
        semantic_backend=semantic_backend_raw,  # type: ignore[arg-type]
        dbt_manifest_path=dbt_manifest_path,
        dbt_semantic_manifest_path=dbt_semantic_manifest_path,
        data_quality_backend=data_quality_backend_raw,  # type: ignore[arg-type]
        gx_root=gx_root,
        lineage_backend=lineage_backend_raw,  # type: ignore[arg-type]
        openlineage_events_path=openlineage_events_path,
        llm_backend=llm_backend_raw,  # type: ignore[arg-type]
        llm_base_url=llm_base_url,
        slm_backend=slm_backend_raw,  # type: ignore[arg-type]
        slm_manifest_path=slm_manifest_path,
        ai_authorization_allowed=False,
        config_file_path=config_file_path,
    )
