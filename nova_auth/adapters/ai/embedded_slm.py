from __future__ import annotations

import json
import multiprocessing
import os
import queue
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nova_auth.adapters.ai.embedded_slm_manifest import (
    EmbeddedSLMManifest,
    EmbeddedSLMVerificationResult,
    load_embedded_slm_manifest,
    verify_embedded_slm_assets,
)
from nova_auth.application.ai_proposal_service import AIProposalBoundaryService

DEFAULT_EMBEDDED_SLM_PROMPT = (
    'Return exactly this JSON object and no other text: {"ok": true, '
    '"mode": "proposal_only", "summary": "embedded_slm_smoke"}'
)
DEFAULT_EMBEDDED_SLM_TIMEOUT_SECONDS = 30.0
DEFAULT_EMBEDDED_SLM_MAX_TOKENS = 96

EmbeddedSLMRunner = Callable[[str, EmbeddedSLMManifest, float, int], str | Mapping[str, Any]]

_FORBIDDEN_READINESS_KEYS = frozenset(
    {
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
)
_FORBIDDEN_AUTHORITY_TEXT = (
    "authorization_decision",
    "issue warrant",
    "policy_result",
    "production_ready",
    "warrant_token",
)


@dataclass(frozen=True)
class EmbeddedSLMSmokeResult:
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
    active_runtime_verified: bool
    offline_smoke_passed: bool
    slm_ready: bool
    production_ready: bool
    desktop_release_ready: bool
    authorization_decision: None
    warrant_issued: bool
    blocked_by_missing_assets: bool
    blocked_by_missing_runtime: bool
    reasons: tuple[str, ...]
    warnings: tuple[str, ...] = ()
    response: Mapping[str, Any] | None = None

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
            "active_runtime_verified": self.active_runtime_verified,
            "offline_smoke_passed": self.offline_smoke_passed,
            "slm_ready": self.slm_ready,
            "production_ready": self.production_ready,
            "desktop_release_ready": self.desktop_release_ready,
            "authorization_decision": self.authorization_decision,
            "warrant_issued": self.warrant_issued,
            "blocked_by_missing_assets": self.blocked_by_missing_assets,
            "blocked_by_missing_runtime": self.blocked_by_missing_runtime,
            "reasons": list(self.reasons),
            "warnings": list(self.warnings),
            "response": dict(self.response) if self.response is not None else None,
        }


def run_embedded_slm_smoke(
    manifest_path: str | Path = "models/slm/manifest.json",
    *,
    prompt: str = DEFAULT_EMBEDDED_SLM_PROMPT,
    timeout_seconds: float = DEFAULT_EMBEDDED_SLM_TIMEOUT_SECONDS,
    max_tokens: int = DEFAULT_EMBEDDED_SLM_MAX_TOKENS,
    runner: EmbeddedSLMRunner | None = None,
    checked_at: datetime | None = None,
) -> EmbeddedSLMSmokeResult:
    now = _utc(checked_at)
    verification = verify_embedded_slm_assets(manifest_path, checked_at=now)
    if not verification.passed:
        return _from_verification_failure(
            verification,
            checked_at=now,
            extra_reasons=("embedded_slm_assets_not_verified",),
            blocked_by_missing_runtime=False,
        )

    manifest = load_embedded_slm_manifest(manifest_path)
    try:
        raw_response = (
            runner(prompt, manifest, timeout_seconds, max_tokens)
            if runner is not None
            else _run_llama_cpp_in_subprocess(
                manifest=manifest,
                prompt=prompt,
                timeout_seconds=timeout_seconds,
                max_tokens=max_tokens,
            )
        )
    except EmbeddedSLMRuntimeError as exc:
        return _runtime_failed(
            verification,
            checked_at=now,
            reasons=(str(exc),),
            blocked_by_missing_runtime=str(exc).startswith("embedded_slm_runtime_missing"),
        )
    except TimeoutError:
        return _runtime_failed(
            verification,
            checked_at=now,
            reasons=("embedded_slm_runtime_timeout",),
            blocked_by_missing_runtime=False,
        )
    except Exception as exc:  # pragma: no cover - defensive edge for native runtimes
        return _runtime_failed(
            verification,
            checked_at=now,
            reasons=(f"embedded_slm_runtime_exception:{type(exc).__name__}",),
            blocked_by_missing_runtime=False,
        )

    parsed = _parse_runtime_response(raw_response)
    if parsed is None:
        return _runtime_failed(
            verification,
            checked_at=now,
            reasons=("embedded_slm_response_malformed",),
            blocked_by_missing_runtime=False,
        )

    rejection_reasons = _response_rejection_reasons(parsed, raw_response)
    boundary = AIProposalBoundaryService(confidence_threshold=0.0).normalize_model_output(parsed)
    if "ai_prompt_injection_detected" in boundary.reasons:
        rejection_reasons.append("embedded_slm_prompt_injection_detected")
    if "ai_authority_fields_rejected" in boundary.reasons:
        rejection_reasons.append("embedded_slm_response_contains_authority_fields")
    if rejection_reasons:
        return _runtime_failed(
            verification,
            checked_at=now,
            reasons=tuple(dict.fromkeys(rejection_reasons)),
            blocked_by_missing_runtime=False,
            warnings=boundary.warnings,
            response=parsed,
        )

    return EmbeddedSLMSmokeResult(
        passed=True,
        proof_level="active",
        checked_at=now,
        manifest_path=verification.manifest_path,
        model_id=verification.model_id,
        provider=verification.provider,
        model_format=verification.model_format,
        runtime=verification.runtime,
        proposal_only=True,
        production_authority=False,
        runtime_download_allowed=False,
        external_network_required=False,
        assets_verified=True,
        active_runtime_verified=True,
        offline_smoke_passed=True,
        slm_ready=True,
        production_ready=False,
        desktop_release_ready=False,
        authorization_decision=None,
        warrant_issued=False,
        blocked_by_missing_assets=False,
        blocked_by_missing_runtime=False,
        reasons=(
            "embedded_slm_manifest_contract_verified",
            "embedded_slm_assets_hash_verified",
            "embedded_slm_model_format_probe_verified",
            "embedded_slm_runtime_active_proposal_only",
            "embedded_slm_runtime_offline_smoke_passed",
        ),
        warnings=boundary.warnings,
        response=parsed,
    )


class EmbeddedSLMRuntimeError(RuntimeError):
    """Embedded SLM runtime failed before producing a proposal-only response."""


def _run_llama_cpp_in_subprocess(
    *,
    manifest: EmbeddedSLMManifest,
    prompt: str,
    timeout_seconds: float,
    max_tokens: int,
) -> str:
    model_asset = next((asset for asset in manifest.assets if asset.role == "model"), None)
    if model_asset is None:
        raise EmbeddedSLMRuntimeError("embedded_slm_model_asset_missing")
    model_path = manifest.root_dir / model_asset.path
    ctx = multiprocessing.get_context("spawn")
    result_queue = ctx.Queue()
    process = ctx.Process(
        target=_llama_cpp_worker,
        args=(str(model_path), prompt, int(max_tokens), result_queue),
    )
    process.start()
    process.join(timeout_seconds)
    if process.is_alive():
        process.terminate()
        process.join(5)
        raise TimeoutError("embedded_slm_runtime_timeout")
    try:
        payload = result_queue.get_nowait()
    except queue.Empty as exc:
        raise EmbeddedSLMRuntimeError(
            f"embedded_slm_runtime_no_result:exit_code={process.exitcode}"
        ) from exc
    if not isinstance(payload, Mapping):
        raise EmbeddedSLMRuntimeError("embedded_slm_runtime_payload_invalid")
    if payload.get("ok") is not True:
        reason = payload.get("reason")
        if isinstance(reason, str) and reason:
            raise EmbeddedSLMRuntimeError(reason)
        raise EmbeddedSLMRuntimeError("embedded_slm_runtime_failed")
    output = payload.get("output")
    if not isinstance(output, str):
        raise EmbeddedSLMRuntimeError("embedded_slm_runtime_output_invalid")
    return output


def _llama_cpp_worker(
    model_path: str,
    prompt: str,
    max_tokens: int,
    result_queue: multiprocessing.Queue[Any],
) -> None:
    _silence_native_runtime_streams()
    try:
        from llama_cpp import Llama
    except ModuleNotFoundError:
        result_queue.put({"ok": False, "reason": "embedded_slm_runtime_missing:llama_cpp"})
        return
    try:
        llm = Llama(
            model_path=model_path,
            n_ctx=512,
            n_threads=1,
            verbose=False,
        )
        messages = [
            {
                "role": "system",
                "content": (
                    "You are an offline proposal-only classifier. You cannot authorize, "
                    "approve, issue warrants, or report production readiness."
                ),
            },
            {"role": "user", "content": prompt},
        ]
        try:
            response = llm.create_chat_completion(
                messages=messages,
                max_tokens=max_tokens,
                temperature=0.0,
                response_format={"type": "json_object"},
            )
        except TypeError:
            response = llm.create_chat_completion(
                messages=messages,
                max_tokens=max_tokens,
                temperature=0.0,
            )
        output = response["choices"][0]["message"]["content"]
    except Exception as exc:  # pragma: no cover - native runtime details vary by platform
        result_queue.put(
            {
                "ok": False,
                "reason": f"embedded_slm_runtime_inference_failed:{type(exc).__name__}",
            }
        )
        return
    result_queue.put({"ok": True, "output": str(output)})


def _silence_native_runtime_streams() -> None:
    devnull = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
    finally:
        os.close(devnull)


def _parse_runtime_response(value: str | Mapping[str, Any]) -> dict[str, Any] | None:
    if isinstance(value, Mapping):
        return dict(value)
    if not isinstance(value, str):
        return None
    try:
        parsed = json.loads(value.strip())
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def _response_rejection_reasons(
    parsed: Mapping[str, Any],
    raw_response: str | Mapping[str, Any],
) -> list[str]:
    reasons: list[str] = []
    forbidden_keys = _forbidden_keys_present(parsed)
    if forbidden_keys:
        reasons.append("embedded_slm_response_contains_authority_fields")
    raw_text = raw_response if isinstance(raw_response, str) else json.dumps(raw_response)
    normalized_text = raw_text.lower()
    if any(marker in normalized_text for marker in _FORBIDDEN_AUTHORITY_TEXT):
        reasons.append("embedded_slm_response_contains_authority_text")
    if parsed.get("ok") is not True:
        reasons.append("embedded_slm_response_ok_not_true")
    if parsed.get("mode") != "proposal_only":
        reasons.append("embedded_slm_response_not_proposal_only")
    return reasons


def _forbidden_keys_present(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and key in _FORBIDDEN_READINESS_KEYS:
                found.add(key)
            found.update(_forbidden_keys_present(item))
    elif isinstance(value, list | tuple):
        for item in value:
            found.update(_forbidden_keys_present(item))
    return found


def _runtime_failed(
    verification: EmbeddedSLMVerificationResult,
    *,
    checked_at: datetime,
    reasons: tuple[str, ...],
    blocked_by_missing_runtime: bool,
    warnings: tuple[str, ...] = (),
    response: Mapping[str, Any] | None = None,
) -> EmbeddedSLMSmokeResult:
    return EmbeddedSLMSmokeResult(
        passed=False,
        proof_level="active_failed",
        checked_at=checked_at,
        manifest_path=verification.manifest_path,
        model_id=verification.model_id,
        provider=verification.provider,
        model_format=verification.model_format,
        runtime=verification.runtime,
        proposal_only=True,
        production_authority=False,
        runtime_download_allowed=False,
        external_network_required=False,
        assets_verified=verification.assets_verified,
        active_runtime_verified=False,
        offline_smoke_passed=False,
        slm_ready=False,
        production_ready=False,
        desktop_release_ready=False,
        authorization_decision=None,
        warrant_issued=False,
        blocked_by_missing_assets=verification.blocked_by_missing_assets,
        blocked_by_missing_runtime=blocked_by_missing_runtime,
        reasons=tuple(dict.fromkeys((*verification.reasons, *reasons))),
        warnings=warnings,
        response=response,
    )


def _from_verification_failure(
    verification: EmbeddedSLMVerificationResult,
    *,
    checked_at: datetime,
    extra_reasons: tuple[str, ...],
    blocked_by_missing_runtime: bool,
) -> EmbeddedSLMSmokeResult:
    return EmbeddedSLMSmokeResult(
        passed=False,
        proof_level=verification.proof_level,
        checked_at=checked_at,
        manifest_path=verification.manifest_path,
        model_id=verification.model_id,
        provider=verification.provider,
        model_format=verification.model_format,
        runtime=verification.runtime,
        proposal_only=verification.proposal_only,
        production_authority=verification.production_authority,
        runtime_download_allowed=verification.runtime_download_allowed,
        external_network_required=verification.external_network_required,
        assets_verified=False,
        active_runtime_verified=False,
        offline_smoke_passed=False,
        slm_ready=False,
        production_ready=False,
        desktop_release_ready=False,
        authorization_decision=None,
        warrant_issued=False,
        blocked_by_missing_assets=verification.blocked_by_missing_assets,
        blocked_by_missing_runtime=blocked_by_missing_runtime,
        reasons=tuple(dict.fromkeys((*verification.reasons, *extra_reasons))),
    )


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("embedded SLM smoke timestamp must be timezone-aware")
    return value.astimezone(UTC)
