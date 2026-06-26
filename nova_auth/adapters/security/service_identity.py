from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256


HEADER_SERVICE_ID = "x-nova-service-id"
HEADER_TIMESTAMP = "x-nova-service-timestamp"
HEADER_SIGNATURE = "x-nova-service-signature"
SIGNATURE_PREFIX = "sha256:"


@dataclass(frozen=True)
class ServiceIdentityConfig:
    enabled: bool
    secret: str
    allowed_service_ids: tuple[str, ...]
    max_skew_seconds: int = 300


@dataclass(frozen=True)
class ServiceIdentityVerification:
    accepted: bool
    service_id: str | None
    reasons: tuple[str, ...]


def sign_service_request(
    *,
    service_id: str,
    secret: str,
    method: str,
    path: str,
    timestamp: datetime,
) -> str:
    """Return deterministic HMAC proof for an internal service-to-service request.

    This is an app-layer service-identity control for tests/staging. Production should
    terminate mTLS at the mesh/gateway and keep this as a second factor, not a replacement.
    """
    payload = canonical_service_identity_payload(
        service_id=service_id,
        method=method,
        path=path,
        timestamp=timestamp,
    )
    digest = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), sha256).hexdigest()
    return SIGNATURE_PREFIX + digest


def canonical_service_identity_payload(
    *,
    service_id: str,
    method: str,
    path: str,
    timestamp: datetime,
) -> str:
    return "\n".join(
        [
            service_id.strip(),
            method.upper().strip(),
            path.strip(),
            _utc(timestamp).isoformat(),
        ]
    )


def verify_service_identity(
    *,
    config: ServiceIdentityConfig,
    service_id: str | None,
    timestamp_raw: str | None,
    signature: str | None,
    method: str,
    path: str,
    now: datetime | None = None,
) -> ServiceIdentityVerification:
    if not config.enabled:
        return ServiceIdentityVerification(True, service_id, ("service_identity_not_required",))
    reasons: list[str] = []
    service = (service_id or "").strip()
    if not service:
        reasons.append("service_id_missing")
    elif service not in config.allowed_service_ids:
        reasons.append("service_id_not_allowed")
    if not config.secret:
        reasons.append("service_identity_secret_missing")
    timestamp = _parse_timestamp(timestamp_raw)
    if timestamp is None:
        reasons.append("service_timestamp_invalid")
    else:
        current = _utc(now)
        skew = abs((current - timestamp).total_seconds())
        if skew > config.max_skew_seconds:
            reasons.append("service_timestamp_skew_exceeded")
    if not signature or not signature.startswith(SIGNATURE_PREFIX):
        reasons.append("service_signature_missing_or_malformed")
    if reasons:
        return ServiceIdentityVerification(False, service or None, tuple(reasons))
    assert timestamp is not None  # guarded above
    expected = sign_service_request(
        service_id=service,
        secret=config.secret,
        method=method,
        path=path,
        timestamp=timestamp,
    )
    if not hmac.compare_digest(expected, signature or ""):
        return ServiceIdentityVerification(False, service, ("service_signature_invalid",))
    return ServiceIdentityVerification(True, service, ("service_identity_verified",))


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
        raise ValueError("service identity timestamp must be timezone-aware")
    return value.astimezone(UTC)
