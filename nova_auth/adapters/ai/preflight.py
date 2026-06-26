from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx

from nova_auth.adapters.ai.base import (
    AI_PROPOSAL_MODE,
    AIModelProposalRequest,
    AIModelResponseError,
    AIRuntimePreflightResult,
    endpoint_is_local_or_private,
)
from nova_auth.adapters.ai.embedded_slm import (
    DEFAULT_EMBEDDED_SLM_TIMEOUT_SECONDS,
    run_embedded_slm_smoke,
)
from nova_auth.adapters.ai.vllm_client import OpenAICompatibleProposalClient
from nova_auth.interfaces.http.config import Settings, load_settings


def run_ai_runtime_preflight(  # noqa: PLR0911
    *,
    settings: Settings | None = None,
    checked_at: datetime | None = None,
    timeout_seconds: float = 2.0,
    model: str = "nova-auth-proposal-smoke",
) -> AIRuntimePreflightResult:
    now = _utc(checked_at)
    cfg = settings or load_settings(strict=False)
    reasons = ["ai_authorization_forbidden"]
    evidence: list[str] = []
    llm_configured = bool(cfg.llm_base_url.strip())
    slm_active = False

    if cfg.slm_backend != "disabled":
        reasons.append(f"slm_backend_configured_proposal_only:{cfg.slm_backend}")
        if cfg.slm_backend != "local_cpu":
            return _failed(
                now=now,
                cfg=cfg,
                reasons=(*reasons, f"slm_backend_runtime_not_implemented:{cfg.slm_backend}"),
                blocked_by_missing_infra=False,
            )
        slm_smoke = run_embedded_slm_smoke(
            cfg.slm_manifest_path,
            timeout_seconds=max(timeout_seconds, DEFAULT_EMBEDDED_SLM_TIMEOUT_SECONDS)
        )
        if not slm_smoke.passed:
            return _failed(
                now=now,
                cfg=cfg,
                reasons=(
                    *reasons,
                    "embedded_slm_runtime_not_verified",
                    *slm_smoke.reasons,
                ),
                blocked_by_missing_infra=(
                    slm_smoke.blocked_by_missing_assets
                    or slm_smoke.blocked_by_missing_runtime
                ),
            )
        slm_active = True
        reasons.extend(
            [
                "embedded_slm_runtime_active_proposal_only",
                "embedded_slm_runtime_not_production_readiness",
            ]
        )
        evidence.extend(
            [
                f"embedded_slm_model:{slm_smoke.model_id}",
                f"embedded_slm_runtime:{slm_smoke.runtime}",
            ]
        )
    else:
        reasons.append("slm_backend_disabled")

    if cfg.llm_backend == "disabled":
        reasons.append("llm_backend_disabled")
        return AIRuntimePreflightResult(
            passed=True,
            proof_level="active" if slm_active else "config_verified",
            checked_at=now,
            proposal_only=True,
            llm_backend=cfg.llm_backend,
            slm_backend=cfg.slm_backend,
            llm_base_url_configured=llm_configured,
            llm_active_infra_verified=False,
            active_infra_verified=slm_active,
            blocked_by_missing_infra=False,
            production_ready=False,
            reasons=tuple(reasons),
            evidence=tuple(evidence),
        )

    if not endpoint_is_local_or_private(cfg.llm_base_url):
        return _failed(
            now=now,
            cfg=cfg,
            reasons=(
                *reasons,
                "llm_endpoint_not_local_or_private",
            ),
            blocked_by_missing_infra=False,
        )

    client = OpenAICompatibleProposalClient(
        base_url=cfg.llm_base_url,
        model=model,
        timeout_seconds=timeout_seconds,
    )
    try:
        response = client.propose_json(
            AIModelProposalRequest(
                prompt='Return {"ok": true, "mode": "proposal_only"}.',
                domain=cfg.domain,
                source_type="runtime_preflight",
                max_tokens=64,
            )
        )
    except httpx.TimeoutException:
        return _failed(
            now=now,
            cfg=cfg,
            reasons=(*reasons, "llm_endpoint_timeout"),
            blocked_by_missing_infra=True,
        )
    except httpx.RequestError:
        return _failed(
            now=now,
            cfg=cfg,
            reasons=(*reasons, "llm_endpoint_unavailable"),
            blocked_by_missing_infra=True,
        )
    except (httpx.HTTPStatusError, AIModelResponseError, ValueError) as exc:
        return _failed(
            now=now,
            cfg=cfg,
            reasons=(*reasons, "llm_response_malformed", exc.__class__.__name__),
            blocked_by_missing_infra=False,
        )

    mode = response.content.get("mode")
    ok = response.content.get("ok")
    if mode != AI_PROPOSAL_MODE or ok is not True:
        return _failed(
            now=now,
            cfg=cfg,
            reasons=(*reasons, "llm_response_not_proposal_only"),
            blocked_by_missing_infra=False,
        )
    if _contains_authority_fields(response.content):
        return _failed(
            now=now,
            cfg=cfg,
            reasons=(*reasons, "llm_response_contains_authority_fields"),
            blocked_by_missing_infra=False,
        )

    return AIRuntimePreflightResult(
        passed=True,
        proof_level="active",
        checked_at=now,
        proposal_only=True,
        llm_backend=cfg.llm_backend,
        slm_backend=cfg.slm_backend,
        llm_base_url_configured=True,
        llm_active_infra_verified=True,
        active_infra_verified=True,
        blocked_by_missing_infra=False,
        production_ready=False,
        reasons=(
            *reasons,
            "llm_endpoint_active_proposal_only",
            "ai_runtime_not_production_readiness",
        ),
        evidence=(
            *evidence,
            f"llm_provider:{response.provider}",
            f"llm_model:{response.model}",
        ),
    )


def _failed(
    *,
    now: datetime,
    cfg: Settings,
    reasons: tuple[str, ...],
    blocked_by_missing_infra: bool,
) -> AIRuntimePreflightResult:
    return AIRuntimePreflightResult(
        passed=False,
        proof_level="active_failed",
        checked_at=now,
        proposal_only=True,
        llm_backend=cfg.llm_backend,
        slm_backend=cfg.slm_backend,
        llm_base_url_configured=bool(cfg.llm_base_url.strip()),
        llm_active_infra_verified=False,
        active_infra_verified=False,
        blocked_by_missing_infra=blocked_by_missing_infra,
        production_ready=False,
        reasons=reasons,
    )


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("AI runtime preflight timestamp must be timezone-aware")
    return value.astimezone(UTC)


def _contains_authority_fields(value: Any) -> bool:
    authority = {
        "active_infra_verified",
        "approved",
        "authorization_decision",
        "decision",
        "desktop_release_ready",
        "policy_result",
        "production_ready",
        "release_ready",
        "slm_ready",
        "warrant",
        "warrant_id",
        "warrant_issued",
        "warrant_token",
    }
    if isinstance(value, dict):
        return bool(authority.intersection(value)) or any(
            _contains_authority_fields(item) for item in value.values()
        )
    if isinstance(value, list | tuple):
        return any(_contains_authority_fields(item) for item in value)
    return False
