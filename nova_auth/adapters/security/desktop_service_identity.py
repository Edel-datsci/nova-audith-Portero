from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from nova_auth.adapters.signing.desktop_keystore import (
    DesktopKeystoreError,
    PrivateKeyProtector,
)

HEADER_SERVICE_ID = "x-nova-service-id"
HEADER_TIMESTAMP = "x-nova-service-timestamp"
HEADER_NONCE = "x-nova-service-nonce"
HEADER_BODY_SHA256 = "x-nova-body-sha256"
HEADER_SIGNATURE = "x-nova-service-signature"
SIGNATURE_PREFIX = "sha256:"
SECRET_FILE_NAME = "service_identity_secret.bin"
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DESKTOP_BIND_HOST_ENV = "NOVA_AUTH_DESKTOP_BIND_HOST"
DESKTOP_ALLOW_NON_LOOPBACK_ENV = "NOVA_AUTH_DESKTOP_ALLOW_NON_LOOPBACK"
DESKTOP_REQUIRE_LOCAL_IDENTITY_ENV = "NOVA_AUTH_DESKTOP_REQUIRE_LOCAL_IDENTITY"
STATUS_NOT_REQUIRED_SINGLE_PROCESS = "not_required_single_process"
STATUS_REQUIRED_ACTIVE = "required_active"


class DesktopServiceIdentityError(RuntimeError):
    """Desktop local service identity failed closed."""


@dataclass(frozen=True)
class LocalIdentityConfig:
    secret: str
    allowed_service_ids: tuple[str, ...]
    max_skew_seconds: int = 120


@dataclass(frozen=True)
class LocalIdentityVerification:
    accepted: bool
    service_id: str | None
    reasons: tuple[str, ...]


@dataclass
class LocalReplayCache:
    """In-memory nonce cache; a (service_id, nonce) pair is accepted exactly once."""

    max_entries: int = 4096
    _seen: dict[tuple[str, str], datetime] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def register(self, service_id: str, nonce: str, *, now: datetime) -> bool:
        key = (service_id, nonce)
        with self._lock:
            if key in self._seen:
                return False
            if len(self._seen) >= self.max_entries:
                oldest = sorted(self._seen.items(), key=lambda item: item[1])
                for stale_key, _ in oldest[: max(1, self.max_entries // 4)]:
                    del self._seen[stale_key]
            self._seen[key] = now
            return True


def resolve_desktop_bind_host(*, explicit: str | None = None) -> tuple[str, list[str]]:
    """Loopback by default; non-loopback binds need an explicit, logged opt-in."""

    reasons: list[str] = []
    host = (explicit if explicit is not None else os.getenv(DESKTOP_BIND_HOST_ENV, "")).strip()
    if not host:
        return "127.0.0.1", ["desktop_bind_loopback_default"]
    if host in LOOPBACK_HOSTS:
        return host, ["desktop_bind_loopback_explicit"]
    allow = os.getenv(DESKTOP_ALLOW_NON_LOOPBACK_ENV, "").strip().lower() in {"1", "true", "yes"}
    if not allow:
        raise DesktopServiceIdentityError(
            f"desktop_non_loopback_bind_refused:{host}"
        )
    reasons.append(f"desktop_non_loopback_bind_explicitly_allowed:{host}")
    return host, reasons


def bootstrap_local_identity_secret(
    keystore_dir: str | Path,
    protector: PrivateKeyProtector,
) -> tuple[str, bool]:
    """Create or load the local HMAC secret, protected like the signing keys.

    Returns (secret, created). The blob is OS-protected (DPAPI on Windows); failure to
    decrypt an existing blob fails closed instead of silently regenerating, because a
    regenerated secret would let a tampered file evict the legitimate one.
    """

    directory = Path(keystore_dir)
    directory.mkdir(parents=True, exist_ok=True)
    secret_file = directory / SECRET_FILE_NAME
    if secret_file.exists():
        try:
            payload = json.loads(protector.unprotect(secret_file.read_bytes()).decode("utf-8"))
        except DesktopKeystoreError:
            raise
        except Exception as exc:
            raise DesktopKeystoreError("service_identity_secret_undecryptable") from exc
        secret = str(payload.get("secret", ""))
        if len(secret) < 32:
            raise DesktopKeystoreError("service_identity_secret_invalid")
        return secret, False
    secret = secrets.token_urlsafe(48)
    blob = protector.protect(
        json.dumps(
            {
                "schema_version": "1.0",
                "purpose": "desktop_local_service_identity_hmac",
                "secret": secret,
                "created_at": datetime.now(UTC).isoformat(),
            },
            sort_keys=True,
        ).encode("utf-8")
    )
    temp = secret_file.with_suffix(".tmp")
    temp.write_bytes(blob)
    os.replace(temp, secret_file)
    return secret, True


def body_sha256(body: bytes) -> str:
    return "sha256:" + sha256(body).hexdigest()


def canonical_local_identity_payload(
    *,
    service_id: str,
    method: str,
    path: str,
    timestamp: datetime,
    nonce: str,
    body_hash: str,
) -> str:
    return "\n".join(
        [
            "nova-auth-desktop-local-identity-v1",
            service_id.strip(),
            method.upper().strip(),
            path.strip(),
            _utc(timestamp).isoformat(),
            nonce.strip(),
            body_hash.strip(),
        ]
    )


def sign_local_request(  # noqa: PLR0913
    *,
    secret: str,
    service_id: str,
    method: str,
    path: str,
    timestamp: datetime,
    nonce: str,
    body: bytes = b"",
) -> dict[str, str]:
    """Return the full identity header set for a local mutating request."""

    body_hash = body_sha256(body)
    payload = canonical_local_identity_payload(
        service_id=service_id,
        method=method,
        path=path,
        timestamp=timestamp,
        nonce=nonce,
        body_hash=body_hash,
    )
    digest = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), sha256).hexdigest()
    return {
        HEADER_SERVICE_ID: service_id,
        HEADER_TIMESTAMP: _utc(timestamp).isoformat(),
        HEADER_NONCE: nonce,
        HEADER_BODY_SHA256: body_hash,
        HEADER_SIGNATURE: SIGNATURE_PREFIX + digest,
    }


def verify_local_request(  # noqa: PLR0912, PLR0913
    *,
    config: LocalIdentityConfig,
    replay_cache: LocalReplayCache,
    headers: dict[str, str],
    method: str,
    path: str,
    body: bytes,
    now: datetime | None = None,
) -> LocalIdentityVerification:
    current = _utc(now)
    reasons: list[str] = []
    service_id = (headers.get(HEADER_SERVICE_ID) or "").strip()
    nonce = (headers.get(HEADER_NONCE) or "").strip()
    signature = (headers.get(HEADER_SIGNATURE) or "").strip()
    claimed_body_hash = (headers.get(HEADER_BODY_SHA256) or "").strip()

    if not config.secret or len(config.secret) < 32:
        return LocalIdentityVerification(False, None, ("local_identity_secret_missing",))
    if not service_id:
        reasons.append("service_id_missing")
    elif service_id not in config.allowed_service_ids:
        reasons.append("service_id_not_allowed")
    timestamp = _parse_timestamp(headers.get(HEADER_TIMESTAMP))
    if timestamp is None:
        reasons.append("service_timestamp_invalid")
    elif abs((current - timestamp).total_seconds()) > config.max_skew_seconds:
        reasons.append("service_timestamp_skew_exceeded")
    if not nonce or len(nonce) < 8:
        reasons.append("service_nonce_missing_or_short")
    if not signature.startswith(SIGNATURE_PREFIX):
        reasons.append("service_signature_missing_or_malformed")
    observed_body_hash = body_sha256(body)
    if claimed_body_hash != observed_body_hash:
        reasons.append("body_hash_mismatch")
    if reasons:
        return LocalIdentityVerification(False, service_id or None, tuple(reasons))

    assert timestamp is not None  # guarded above
    payload = canonical_local_identity_payload(
        service_id=service_id,
        method=method,
        path=path,
        timestamp=timestamp,
        nonce=nonce,
        body_hash=observed_body_hash,
    )
    expected = SIGNATURE_PREFIX + hmac.new(
        config.secret.encode("utf-8"), payload.encode("utf-8"), sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return LocalIdentityVerification(False, service_id, ("service_signature_invalid",))
    # Replay registration happens only after a valid signature, so attackers cannot
    # poison the cache and lock out the legitimate caller with forged requests.
    if not replay_cache.register(service_id, nonce, now=current):
        return LocalIdentityVerification(False, service_id, ("service_nonce_replayed",))
    return LocalIdentityVerification(True, service_id, ("local_service_identity_verified",))


def desktop_service_identity_status(*, required: bool, secret_bootstrapped: bool) -> dict[str, object]:
    """Honest desktop process-model report; single-process mode is never fake-verified."""

    if not required:
        return {
            "required": False,
            "status": STATUS_NOT_REQUIRED_SINGLE_PROCESS,
            "reasons": [
                "desktop_single_process_no_protected_interprocess_http_surface",
                "identity_not_required_is_an_honest_claim_not_a_verification",
            ],
            "production_ready": False,
        }
    return {
        "required": True,
        "status": STATUS_REQUIRED_ACTIVE if secret_bootstrapped else "blocked_missing_secret",
        "reasons": [
            "desktop_multi_process_local_identity_enforced"
            if secret_bootstrapped
            else "local_identity_required_but_secret_missing_fail_closed",
        ],
        "production_ready": False,
    }


def build_desktop_identity_middleware(  # noqa: PLR0915
    config: LocalIdentityConfig,
    replay_cache: LocalReplayCache | None = None,
):
    """ASGI middleware enforcing local identity on every mutating HTTP request."""

    from starlette.requests import Request
    from starlette.responses import JSONResponse

    cache = replay_cache or LocalReplayCache()

    class DesktopServiceIdentityMiddleware:
        def __init__(self, app) -> None:
            self.app = app

        async def __call__(self, scope, receive, send) -> None:
            if scope["type"] != "http" or scope["method"] not in MUTATING_METHODS:
                await self.app(scope, receive, send)
                return
            request = Request(scope, receive=receive)
            body = await request.body()
            verification = verify_local_request(
                config=config,
                replay_cache=cache,
                headers={key.lower(): value for key, value in request.headers.items()},
                method=scope["method"],
                path=scope["path"],
                body=body,
            )
            if not verification.accepted:
                response = JSONResponse(
                    status_code=401,
                    content={
                        "detail": "local_service_identity_required",
                        "reasons": list(verification.reasons),
                    },
                )
                await response(scope, receive, send)
                return

            async def replay_body() -> dict[str, object]:
                return {"type": "http.request", "body": body, "more_body": False}

            await self.app(scope, replay_body, send)

    return DesktopServiceIdentityMiddleware


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("desktop service identity timestamp must be timezone-aware")
    return value.astimezone(UTC)
