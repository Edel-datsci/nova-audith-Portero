from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from typing import Protocol

KEY_PURPOSE_WARRANT_SIGNING = "warrant_signing"
KEY_PURPOSE_DECISION_LEASE_SIGNING = "decision_lease_signing"
KEY_PURPOSE_PREFLIGHT_ARTIFACT_SIGNING = "preflight_artifact_signing"
KEY_PURPOSE_POLICY_BUNDLE_SIGNING = "policy_bundle_signing"
KEY_PURPOSE_BACKUP_SNAPSHOT_SIGNING = "backup_snapshot_signing"


@dataclass(frozen=True)
class KeyDescriptor:
    schema_version: str
    key_id: str
    key_version: int
    key_purpose: str
    algorithm: str
    backend: str
    status: str
    production_ready: bool
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class SignatureEnvelope:
    schema_version: str
    algorithm: str
    key_id: str
    key_version: int
    key_purpose: str
    signed_at: datetime
    signature: str
    payload_hash: str
    context: dict[str, str]

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "key_version": self.key_version,
            "key_purpose": self.key_purpose,
            "signed_at": self.signed_at.isoformat(),
            "signature": self.signature,
            "payload_hash": self.payload_hash,
            "context": dict(sorted(self.context.items())),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> SignatureEnvelope:
        signed_at_raw = payload.get("signed_at")
        if not isinstance(signed_at_raw, str):
            raise ValueError("signature envelope missing signed_at")
        signed_at = datetime.fromisoformat(signed_at_raw.replace("Z", "+00:00"))
        context_raw = payload.get("context")
        if not isinstance(context_raw, dict):
            raise ValueError("signature envelope missing context")
        context = {str(key): str(value) for key, value in context_raw.items()}
        return cls(
            schema_version=str(payload.get("schema_version", "")),
            algorithm=str(payload.get("algorithm", "")),
            key_id=str(payload.get("key_id", "")),
            key_version=int(payload.get("key_version", 0)),
            key_purpose=str(payload.get("key_purpose", "")),
            signed_at=_utc(signed_at),
            signature=str(payload.get("signature", "")),
            payload_hash=str(payload.get("payload_hash", "")),
            context=context,
        )


@dataclass(frozen=True)
class SignatureVerificationResult:
    accepted: bool
    key_id: str | None
    key_version: int | None
    reasons: tuple[str, ...]


class SigningKeyRotatorPort(Protocol):
    """Rotation contract shared by the dev keyring and the desktop keystore."""

    @property
    def active_key_id(self) -> str: ...

    def rotate(
        self,
        *,
        retire_previous: bool = True,
        rotated_at: datetime | None = None,
    ) -> tuple[str, str, list[str]]: ...


class KeyManagementPort(Protocol):
    backend_name: str
    production_ready: bool

    def active_key(self, *, key_purpose: str) -> KeyDescriptor: ...

    def sign(
        self,
        *,
        key_purpose: str,
        payload: bytes,
        context: dict[str, str],
        signed_at: datetime | None = None,
    ) -> SignatureEnvelope: ...

    def verify(
        self,
        *,
        envelope: SignatureEnvelope,
        payload: bytes,
        context: dict[str, str],
    ) -> SignatureVerificationResult: ...


def signature_input_bytes(*, key_purpose: str, payload: bytes, context: dict[str, str]) -> bytes:
    body = {
        "schema_version": "1.0",
        "key_purpose": key_purpose,
        "payload_hash": payload_sha256(payload),
        "payload_b64": b64url_encode(payload),
        "context": normalize_context(context),
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def normalize_context(context: dict[str, str]) -> dict[str, str]:
    return {str(key): str(value) for key, value in sorted(context.items())}


def payload_sha256(payload: bytes) -> str:
    return "sha256:" + sha256(payload).hexdigest()


def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("key-management timestamp must be timezone-aware")
    return value.astimezone(UTC)
