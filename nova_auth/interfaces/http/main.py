from __future__ import annotations

import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from nova_auth.adapters.data_quality_gx import GreatExpectationsDataQualityAdapter
from nova_auth.adapters.executor_mock.executor import MockExecutor
from nova_auth.adapters.lineage_mock.adapter import MockLineageAdapter
from nova_auth.adapters.lineage_openlineage import OpenLineageFileAdapter
from nova_auth.adapters.persistence.database import build_engine, build_session_factory
from nova_auth.adapters.persistence.desktop_sqlite import (
    DESKTOP_SQLITE_METADATA_TABLE,
    DESKTOP_SQLITE_SCHEMA_VERSION,
    acquire_desktop_sqlite_lock,
    build_desktop_sqlite_engine,
    run_desktop_sqlite_preflight,
)
from nova_auth.adapters.persistence.preflight import run_database_preflight
from nova_auth.adapters.persistence.repositories import (
    InMemoryActionRegistry,
    InMemoryDomainModeConfigRepository,
    InMemoryEvidenceRegistry,
    InMemoryLedger,
    InMemoryWarrantRegistry,
)
from nova_auth.adapters.persistence.sqlalchemy_repositories import (
    SqlAlchemyActionRegistry,
    SqlAlchemyAuthorizationDecisionRepository,
    SqlAlchemyDomainModeConfigRepository,
    SqlAlchemyEvidenceRegistry,
    SqlAlchemyLedger,
    SqlAlchemyProbeRecommendationRepository,
    SqlAlchemyWarrantRegistry,
)
from nova_auth.adapters.policy_opa.client import (
    InProcessOpaPolicyEngineAdapter,
    OpaPolicyEngineAdapter,
)
from nova_auth.adapters.quality_mock.adapter import MockDataQualityAdapter
from nova_auth.adapters.security.desktop_policy_bundle import (
    GOLDEN_CORPUS_RELATIVE,
    bundle_requires_reinstall,
    install_desktop_policy_bundle,
    run_desktop_policy_bundle_preflight,
)
from nova_auth.adapters.security.desktop_policy_runtime import (
    load_golden_corpus,
    run_in_process_golden_corpus,
)
from nova_auth.interfaces.http.panel_security import (
    PanelSecurityMiddleware,
    PanelSessionManager,
)
from nova_auth.interfaces.http.routers.panel import build_panel_router
from nova_auth.adapters.security.desktop_service_identity import (
    DESKTOP_REQUIRE_LOCAL_IDENTITY_ENV,
    LocalIdentityConfig,
    bootstrap_local_identity_secret,
    build_desktop_identity_middleware,
    desktop_service_identity_status,
)
from nova_auth.adapters.security.service_identity import ServiceIdentityConfig
from nova_auth.adapters.security.workload_identity import (
    WorkloadIdentityConfig,
    is_production_capable_service_identity_mode,
)
from nova_auth.adapters.semantic_dbt import DbtSemanticLayerAdapter
from nova_auth.adapters.semantic_mock.adapter import MockSemanticLayerAdapter
from nova_auth.adapters.signing.desktop_keystore import (
    DesktopKeystore,
    DesktopKeystoreKeyManagementAdapter,
    build_protector,
    resolve_desktop_keystore_backend,
)
from nova_auth.adapters.signing.keyring import RotatingEd25519KeyStore
from nova_auth.adapters.signing.local_kms import (
    KeyManagementWarrantSigner,
    KeyManagementWarrantVerifier,
    LocalKeyManagementAdapter,
)
from nova_auth.application.action_service import ActionRegistryService
from nova_auth.application.agent_tool_gateway_service import AgentToolGatewayService
from nova_auth.application.ai_extraction_service import AIExtractionService
from nova_auth.application.alerting_service import AlertingService
from nova_auth.application.authorization_service import AuthorizationService
from nova_auth.application.certification_service import CertificationService
from nova_auth.application.dashboard_service import DashboardService
from nova_auth.application.evidence_service import EvidenceIngestionService
from nova_auth.application.evidence_trust_service import EvidenceTrustService
from nova_auth.application.hardening_service import HardeningService
from nova_auth.application.ledger_service import LedgerService
from nova_auth.application.mode_service import DomainModeService
from nova_auth.application.pilot_service import PilotEndToEndService
from nova_auth.application.probe_service import ProbeEngineService
from nova_auth.application.production_controls_service import ProductionControlsService
from nova_auth.application.release_candidate_service import ReleaseCandidateService
from nova_auth.application.tier_classifier_service import TierClassifierService
from nova_auth.application.warrant_service import WarrantIssuerService
from nova_auth.domain.models import Actor, DomainModeConfig
from nova_auth.interfaces.http.config import load_settings
from nova_auth.interfaces.http.middleware import (
    ServiceIdentityMiddleware,
    WorkloadIdentityMiddleware,
)
from nova_auth.interfaces.http.routers.actions import build_actions_router
from nova_auth.interfaces.http.routers.agent_tools import build_agent_tools_router
from nova_auth.interfaces.http.routers.ai import build_ai_router
from nova_auth.interfaces.http.routers.authorization import build_authorization_router
from nova_auth.interfaces.http.routers.certifications import build_certifications_router
from nova_auth.interfaces.http.routers.evidence import build_evidence_router
from nova_auth.interfaces.http.routers.execution import build_execution_router
from nova_auth.interfaces.http.routers.hardening import build_hardening_router
from nova_auth.interfaces.http.routers.ledger import build_ledger_router
from nova_auth.interfaces.http.routers.modes import build_modes_router
from nova_auth.interfaces.http.routers.pilot import build_pilot_router
from nova_auth.interfaces.http.routers.probes import build_probes_router
from nova_auth.interfaces.http.routers.production_controls import build_production_controls_router
from nova_auth.interfaces.http.routers.release import build_release_router
from nova_auth.interfaces.http.routers.reports import build_reports_router
from nova_auth.interfaces.http.routers.trust import build_trust_router
from nova_auth.interfaces.http.routers.warrants import build_warrant_router
from nova_auth.interfaces.sdk.pep import PepClient


def create_app() -> FastAPI:  # noqa: PLR0912, PLR0915
    app = FastAPI(
        title="NOVA-AUTH",
        version="0.1.0",
        description="Warranted BI/AI action authorization control plane",
    )

    settings = load_settings(strict=False)
    if settings.require_service_identity and settings.service_identity_mode == "hmac_shared_secret":
        app.add_middleware(
            ServiceIdentityMiddleware,
            config=ServiceIdentityConfig(
                enabled=True,
                secret=settings.service_identity_secret,
                allowed_service_ids=settings.allowed_service_ids,
                max_skew_seconds=settings.service_identity_max_skew_seconds,
            ),
        )
    elif settings.require_service_identity and is_production_capable_service_identity_mode(
        settings.service_identity_mode
    ):
        app.add_middleware(
            WorkloadIdentityMiddleware,
            config=WorkloadIdentityConfig(
                mode=settings.service_identity_mode,
                allowed_service_ids=settings.allowed_service_ids,
                mtls_client_cert_header=settings.mtls_client_cert_header,
                workload_identity_header=settings.workload_identity_header,
                trusted_proxy_header=settings.trusted_identity_proxy_header,
                trusted_proxy_value=settings.trusted_identity_proxy_value,
                spiffe_allowed_ids=settings.spiffe_allowed_ids,
            ),
        )

    # Local governance panel. The panel surface gets its own session
    # gating plus Origin/Host enforcement (CSRF/DNS-rebinding fail closed) and adds no
    # authority path: every endpoint is a read-only projection of existing services.
    panel_session_manager = PanelSessionManager()
    app.add_middleware(PanelSecurityMiddleware, session_manager=panel_session_manager)
    app.state.panel_session_manager = panel_session_manager

    desktop_policy_bundle_preflight = None
    if settings.runtime_mode.value == "desktop_local":
        # Surface the single-use panel access URL for the desktop user. The token file
        # lives in the same user-only appdata trust domain as the DPAPI keystore, is
        # single-use, and expires in minutes.
        panel_port = os.getenv("NOVA_AUTH_PANEL_PORT", "8765").strip() or "8765"
        panel_url = panel_session_manager.panel_url(port=int(panel_port))
        access_file = settings.runtime_paths.data_dir / "panel_access.txt"
        access_file.parent.mkdir(parents=True, exist_ok=True)
        access_file.write_text(panel_url + "\n", encoding="utf-8")
        app.state.panel_access_file = str(access_file)
        print(f"NOVA-AUTH panel: {panel_url}", flush=True)

        bundle_dir = Path(settings.desktop_policy_bundle_dir)
        # Anchor the policy source to the installed package root, not the process CWD, so a
        # malicious working directory cannot become the bundle source on first run/upgrade.
        source_policies = Path(__file__).resolve().parents[3] / "policies"
        if not source_policies.is_dir():
            source_policies = Path("policies")
        if source_policies.is_dir() and bundle_requires_reinstall(bundle_dir):
            install_desktop_policy_bundle(
                source_dir=source_policies,
                bundle_dir=bundle_dir,
            )
        desktop_policy_bundle_preflight = run_desktop_policy_bundle_preflight(bundle_dir)
        if not desktop_policy_bundle_preflight.passed:
            reasons = ",".join(desktop_policy_bundle_preflight.reasons)
            raise RuntimeError(f"desktop policy bundle failed closed: {reasons}")
        try:
            corpus = load_golden_corpus(bundle_dir / GOLDEN_CORPUS_RELATIVE)
            corpus_failures = run_in_process_golden_corpus(
                corpus,
                policy_bundle_id=desktop_policy_bundle_preflight.policy_bundle_id,
                policy_commit_sha=desktop_policy_bundle_preflight.policy_commit_sha,
            )
        except RuntimeError as exc:
            raise RuntimeError(f"desktop policy golden corpus failed closed: {exc}") from exc
        if corpus_failures:
            raise RuntimeError(
                "desktop policy golden corpus failed closed: "
                + ",".join(corpus_failures[:5])
            )

    db_engine = None
    db_preflight = None
    desktop_sqlite_preflight = None
    desktop_sqlite_lock = None
    authorization_decision_repository = None
    probe_recommendation_repository = None
    if settings.persistence_backend == "postgres":
        db_preflight = run_database_preflight(
            settings.database_url,
            connect_timeout_seconds=settings.db_connect_timeout_seconds,
            statement_timeout_ms=settings.db_statement_timeout_ms,
        )
        if not db_preflight.passed:
            reasons = ",".join(db_preflight.reasons)
            raise RuntimeError(f"postgres persistence backend failed closed: {reasons}")
        db_engine = build_engine(
            settings.database_url,
            connect_timeout_seconds=settings.db_connect_timeout_seconds,
            statement_timeout_ms=settings.db_statement_timeout_ms,
        )
        session_factory = build_session_factory(db_engine)
        registry = SqlAlchemyEvidenceRegistry(session_factory)
        ledger = SqlAlchemyLedger(session_factory)
        warrant_registry = SqlAlchemyWarrantRegistry(session_factory)
        action_registry = SqlAlchemyActionRegistry(session_factory)
        mode_repository = SqlAlchemyDomainModeConfigRepository(session_factory)
        authorization_decision_repository = SqlAlchemyAuthorizationDecisionRepository(
            session_factory
        )
        probe_recommendation_repository = SqlAlchemyProbeRecommendationRepository(session_factory)
    elif settings.persistence_backend == "desktop_sqlite":
        try:
            desktop_sqlite_lock = acquire_desktop_sqlite_lock(settings.desktop_sqlite_path)
            desktop_sqlite_preflight = run_desktop_sqlite_preflight(
                settings.desktop_sqlite_path,
                lock=desktop_sqlite_lock,
            )
            if not desktop_sqlite_preflight.passed:
                reasons = ",".join(desktop_sqlite_preflight.reasons)
                raise RuntimeError(f"desktop sqlite persistence backend failed closed: {reasons}")
        except Exception:
            if desktop_sqlite_lock is not None:
                desktop_sqlite_lock.release()
            raise
        db_engine = build_desktop_sqlite_engine(settings.desktop_sqlite_path)
        session_factory = build_session_factory(db_engine)
        registry = SqlAlchemyEvidenceRegistry(session_factory)
        ledger = SqlAlchemyLedger(session_factory)
        warrant_registry = SqlAlchemyWarrantRegistry(session_factory)
        action_registry = SqlAlchemyActionRegistry(session_factory)
        mode_repository = SqlAlchemyDomainModeConfigRepository(session_factory)
        authorization_decision_repository = SqlAlchemyAuthorizationDecisionRepository(
            session_factory
        )
        probe_recommendation_repository = SqlAlchemyProbeRecommendationRepository(session_factory)
    else:
        registry = InMemoryEvidenceRegistry()
        ledger = InMemoryLedger()
        warrant_registry = InMemoryWarrantRegistry()
        action_registry = InMemoryActionRegistry()
        mode_repository = InMemoryDomainModeConfigRepository()
    evidence_service = EvidenceIngestionService(registry=registry, ledger=ledger)
    ledger_service = LedgerService(ledger=ledger)
    tier_classifier = TierClassifierService(registry=registry, ledger=ledger)
    if settings.semantic_backend == "dbt_manifest":
        semantic_layer = DbtSemanticLayerAdapter(
            manifest_path=settings.dbt_manifest_path or None,
            semantic_manifest_path=settings.dbt_semantic_manifest_path or None,
        )
    else:
        semantic_layer = MockSemanticLayerAdapter()
    if settings.data_quality_backend == "great_expectations":
        quality_adapter = GreatExpectationsDataQualityAdapter(settings.gx_root)
    else:
        quality_adapter = MockDataQualityAdapter()
    if settings.lineage_backend == "openlineage_file":
        lineage_adapter = OpenLineageFileAdapter(settings.openlineage_events_path)
    else:
        lineage_adapter = MockLineageAdapter()
    certification_service = CertificationService(evidence_registry=registry, ledger=ledger)
    trust_service = EvidenceTrustService(
        evidence_registry=registry,
        warrant_registry=warrant_registry,
        ledger=ledger,
        semantic_layer=semantic_layer,
        quality_adapter=quality_adapter,
        lineage_adapter=lineage_adapter,
    )
    desktop_keystore = None
    desktop_identity_status = None
    if settings.runtime_mode.value == "desktop_local":
        # Persistent OS-protected signing keys; any keystore failure
        # (backend mismatch, undecryptable blob, tampering) refuses startup fail-closed.
        keystore_backend = resolve_desktop_keystore_backend()
        protector = build_protector(keystore_backend)
        desktop_keystore = DesktopKeystore.initialize_if_missing(
            settings.runtime_paths.keystore_dir,
            protector,
        )
        key_store = desktop_keystore
        key_management = DesktopKeystoreKeyManagementAdapter(desktop_keystore)
        # Multi-process desktop deployments enforce local HMAC identity
        # on every mutating route; single-process mode is reported honestly, never faked.
        require_local_identity = (
            os.getenv(DESKTOP_REQUIRE_LOCAL_IDENTITY_ENV, "").strip().lower()
            in {"1", "true", "yes"}
        )
        if require_local_identity:
            local_secret, _secret_created = bootstrap_local_identity_secret(
                settings.runtime_paths.keystore_dir,
                protector,
            )
            app.add_middleware(
                build_desktop_identity_middleware(
                    LocalIdentityConfig(
                        secret=local_secret,
                        allowed_service_ids=settings.allowed_service_ids,
                        max_skew_seconds=settings.service_identity_max_skew_seconds,
                    )
                )
            )
            desktop_identity_status = desktop_service_identity_status(
                required=True, secret_bootstrapped=True
            )
        else:
            desktop_identity_status = desktop_service_identity_status(
                required=False, secret_bootstrapped=False
            )
    else:
        key_store = RotatingEd25519KeyStore()
        key_management = LocalKeyManagementAdapter(key_store)
    warrant_service = WarrantIssuerService(
        evidence_registry=registry,
        warrant_registry=warrant_registry,
        ledger=ledger,
        signer=KeyManagementWarrantSigner(key_management),
        verifier=KeyManagementWarrantVerifier(key_management),
    )
    dashboard_service = DashboardService(ledger=ledger, warrant_service=warrant_service)
    probe_service = ProbeEngineService(ledger=ledger)
    action_service = ActionRegistryService(registry=action_registry, ledger=ledger)
    action_service.load_default_taxonomy()
    mode_service = DomainModeService(repository=mode_repository, ledger=ledger)
    mode_repository.save(
        DomainModeConfig(
            schema_version="1.0",
            domain="internal_bi_reporting_ops_sales",
            mode="deny",
            version=1,
            updated_by=Actor(type="service", id="bootstrap", roles=["platform_admin"]),
            reason=(
                "MVP bootstrap default: fail closed until domain owner switches to observe or warn."
            ),
            approval_ticket="BOOTSTRAP-ADR-004",
            updated_at=datetime(2026, 6, 8, tzinfo=UTC),
            max_cache_ttl_seconds=86_400,
        )
    )
    if settings.policy_engine_backend == "opa_http":
        if not settings.opa_url:
            raise RuntimeError("NOVA_AUTH_POLICY_ENGINE=opa_http requires OPA_URL")
        policy_engine = OpaPolicyEngineAdapter(opa_url=settings.opa_url)
    elif desktop_policy_bundle_preflight is not None and desktop_policy_bundle_preflight.passed:
        policy_engine = InProcessOpaPolicyEngineAdapter(
            policy_bundle_id=desktop_policy_bundle_preflight.policy_bundle_id,
            policy_commit_sha=desktop_policy_bundle_preflight.policy_commit_sha,
        )
    else:
        policy_engine = None
    authorization_service = AuthorizationService(
        action_service=action_service,
        warrant_service=warrant_service,
        ledger=ledger,
        policy_engine=policy_engine,
        mode_service=mode_service,
    )
    mock_executor = MockExecutor(ledger=ledger)
    pep_client = PepClient(
        authorization_service=authorization_service,
        warrant_service=warrant_service,
        executor=mock_executor,
        ledger=ledger,
        probe_engine=probe_service,
    )
    app.state.settings = settings
    app.state.runtime_paths = settings.runtime_paths
    app.state.desktop_policy_bundle_preflight = desktop_policy_bundle_preflight
    app.state.evidence_registry = registry
    app.state.ledger = ledger
    app.state.warrant_registry = warrant_registry
    app.state.action_registry = action_registry
    app.state.mode_repository = mode_repository
    app.state.db_engine = db_engine
    app.state.db_preflight = db_preflight
    app.state.desktop_sqlite_preflight = desktop_sqlite_preflight
    app.state.desktop_sqlite_lock = desktop_sqlite_lock
    app.state.authorization_decision_repository = authorization_decision_repository
    app.state.probe_recommendation_repository = probe_recommendation_repository
    app.state.evidence_service = evidence_service
    app.state.ledger_service = ledger_service
    app.state.alerting_service = AlertingService(ledger_service=ledger_service)
    app.state.dashboard_service = dashboard_service
    app.state.probe_service = probe_service
    app.state.tier_classifier = tier_classifier
    app.state.semantic_layer = semantic_layer
    app.state.quality_adapter = quality_adapter
    app.state.lineage_adapter = lineage_adapter
    app.state.certification_service = certification_service
    app.state.trust_service = trust_service
    app.state.key_store = key_store
    app.state.key_management = key_management
    app.state.desktop_keystore = desktop_keystore
    app.state.desktop_service_identity_status = desktop_identity_status
    app.state.warrant_service = warrant_service
    app.state.action_service = action_service
    app.state.mode_service = mode_service
    app.state.authorization_service = authorization_service
    app.state.mock_executor = mock_executor
    agent_tool_gateway = AgentToolGatewayService(pep=pep_client, ledger=ledger)
    app.state.pep_client = pep_client
    app.state.agent_tool_gateway = agent_tool_gateway
    pilot_service = PilotEndToEndService(
        evidence_service=evidence_service,
        trust_service=trust_service,
        tier_classifier=tier_classifier,
        certification_service=certification_service,
        warrant_service=warrant_service,
        pep=pep_client,
        ledger_service=ledger_service,
        dashboard_service=dashboard_service,
    )
    app.state.pilot_service = pilot_service
    hardening_service = HardeningService(
        evidence_registry=registry,
        warrant_registry=warrant_registry,
        action_registry=action_registry,
        mode_repository=mode_repository,
        ledger=ledger,
        ledger_service=ledger_service,
        authorization_service=authorization_service,
        warrant_service=warrant_service,
        key_store=key_store,
    )
    app.state.hardening_service = hardening_service
    release_candidate_service = ReleaseCandidateService(
        pilot_service=pilot_service,
        hardening_service=hardening_service,
    )
    app.state.release_candidate_service = release_candidate_service
    production_controls_service = ProductionControlsService()
    app.state.production_controls_service = production_controls_service
    ai_extraction_service = AIExtractionService.local_rules()
    app.state.ai_extraction_service = ai_extraction_service
    app.include_router(build_ai_router(ai_extraction_service))
    app.include_router(build_actions_router(action_service))
    app.include_router(build_authorization_router(authorization_service))
    app.include_router(build_modes_router(mode_service))
    app.include_router(build_ledger_router(ledger_service))
    app.include_router(build_reports_router(dashboard_service))
    app.include_router(
        build_panel_router(
            session_manager=panel_session_manager,
            ledger_service=ledger_service,
            dashboard_service=dashboard_service,
            mode_service=mode_service,
            warrant_service=warrant_service,
            data_dir=settings.runtime_paths.data_dir,
            default_domain=settings.domain,
            desktop_keystore=desktop_keystore,
            app_summary={
                "service_name": settings.service_name,
                "runtime_mode": settings.runtime_mode.value,
                "domain": settings.domain,
            },
        )
    )
    panel_static_dir = Path(__file__).resolve().parent / "panel_static"
    if panel_static_dir.is_dir():
        app.mount(
            "/panel",
            StaticFiles(directory=str(panel_static_dir), html=True),
            name="panel_static",
        )
    app.include_router(build_probes_router(probe_service))
    app.include_router(build_pilot_router(pilot_service))
    app.include_router(build_hardening_router(hardening_service))
    app.include_router(build_release_router(release_candidate_service))
    app.include_router(build_production_controls_router(production_controls_service))
    app.include_router(build_execution_router(pep_client))
    app.include_router(build_agent_tools_router(agent_tool_gateway))
    app.include_router(build_trust_router(trust_service))
    app.include_router(build_certifications_router(certification_service))
    app.include_router(build_evidence_router(evidence_service, ledger, tier_classifier))
    app.include_router(build_warrant_router(warrant_service))

    @app.get("/health")
    def health() -> dict[str, Any]:
        settings = load_settings(strict=False)
        controls = production_controls_service.status(settings=settings)
        desktop_db_ok = bool(
            settings.persistence_backend == "desktop_sqlite"
            and desktop_sqlite_preflight is not None
            and desktop_sqlite_preflight.passed
            and _desktop_sqlite_runtime_health_ok(settings.desktop_sqlite_path)
        )
        postgres_db_ok = bool(
            settings.persistence_backend == "postgres"
            and db_preflight is not None
            and db_preflight.passed
        )
        desktop_policy_bundle_ok = bool(
            settings.runtime_mode.value == "desktop_local"
            and desktop_policy_bundle_preflight is not None
            and desktop_policy_bundle_preflight.passed
        )
        config_ok = (
            settings.persistence_backend in {"memory", "desktop_sqlite"}
            and settings.policy_engine_backend == "python"
        ) or bool(settings.database_url and settings.opa_url)
        policy_engine_configured = settings.policy_engine_backend == "python" or bool(
            settings.opa_url
        )
        if controls.service_identity_configured:
            service_identity_status = "configured"
        elif not controls.service_identity_required:
            service_identity_status = "not_required"
        else:
            service_identity_status = "degraded"
        checks = {
            "config": "ok" if config_ok else "degraded",
            "database": "ok" if desktop_db_ok or postgres_db_ok else "degraded",
            "policy_engine": "configured" if policy_engine_configured else "degraded",
            "desktop_policy_bundle": "ok"
            if desktop_policy_bundle_ok or settings.runtime_mode.value != "desktop_local"
            else "degraded",
            "persistence_backend": settings.persistence_backend,
            "service_identity": service_identity_status,
        }
        ok_values = {"ok", "configured", "memory", "desktop_sqlite", "postgres", "not_required"}
        status = "ok" if all(v in ok_values for v in checks.values()) else "degraded"
        return {
            "status": status,
            "service": settings.service_name,
            "domain": settings.domain,
            "runtime_mode": settings.runtime_mode.value,
            "mode": settings.enforcement_mode.value,
            "ai": {
                "llm_backend": settings.llm_backend,
                "slm_backend": settings.slm_backend,
                "authorization_allowed": settings.ai_authorization_allowed,
            },
            "checks": checks,
        }

    @app.get("/")
    def root() -> dict[str, str]:
        return {"service": "nova-auth", "status": "scaffolded"}

    if desktop_sqlite_lock is not None:
        if hasattr(app, "add_event_handler"):
            app.add_event_handler("shutdown", desktop_sqlite_lock.release)
        else:
            app.router.on_shutdown.append(desktop_sqlite_lock.release)

    return app


app = create_app()


def _desktop_sqlite_runtime_health_ok(sqlite_path: str | Path) -> bool:
    path = Path(sqlite_path).expanduser()
    if not path.is_file():
        return False
    try:
        uri = path.resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True) as connection:
            quick_check = str(connection.execute("pragma quick_check").fetchone()[0])
            if quick_check.lower() != "ok":
                return False
            metadata = connection.execute(
                f"select schema_version from {DESKTOP_SQLITE_METADATA_TABLE} where id = 1"
            ).fetchone()
            return metadata is not None and int(metadata[0]) == DESKTOP_SQLITE_SCHEMA_VERSION
    except Exception:
        return False
