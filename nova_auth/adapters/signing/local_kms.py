from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nova_auth.adapters.signing.keyring import RotatingEd25519KeyStore
from nova_auth.adapters.signing.signer import SIGNATURE_PREFIX, warrant_payload_bytes
from nova_auth.application.key_management import (
    KEY_PURPOSE_WARRANT_SIGNING,
    KeyDescriptor,
    KeyManagementPort,
    SignatureEnvelope,
    SignatureVerificationResult,
    b64url_decode,
    b64url_encode,
    normalize_context,
    payload_sha256,
    signature_input_bytes,
)
from nova_auth.domain.models import WarrantToken


@dataclass(frozen=True)
class LocalKeyManagementAdapter:
    """Local key-management adapter for tests and dev.

    It centralizes signing behind the same port production adapters will implement, but
    it is not production-ready because private key material lives in process memory.
    """

    store: RotatingEd25519KeyStore
    backend_name: str = "local"
    production_ready: bool = False

    def active_key(self, *, key_purpose: str) -> KeyDescriptor:
        return KeyDescriptor(
            schema_version="1.0",
            key_id=self.store.active_key_id,
            key_version=1,
            key_purpose=key_purpose,
            algorithm="ed25519-local",
            backend=self.backend_name,
            status="active",
            production_ready=False,
            reasons=("local_key_material_not_production_ready",),
        )

    def sign(
        self,
        *,
        key_purpose: str,
        payload: bytes,
        context: dict[str, str],
        signed_at: datetime | None = None,
    ) -> SignatureEnvelope:
        now = _utc(signed_at)
        descriptor = self.active_key(key_purpose=key_purpose)
        private_key = Ed25519PrivateKey.from_private_bytes(self.store.active_seed())
        signature = private_key.sign(
            signature_input_bytes(
                key_purpose=key_purpose,
                payload=payload,
                context=normalize_context(context),
            )
        )
        return SignatureEnvelope(
            schema_version="1.0",
            algorithm=descriptor.algorithm,
            key_id=descriptor.key_id,
            key_version=descriptor.key_version,
            key_purpose=key_purpose,
            signed_at=now,
            signature=b64url_encode(signature),
            payload_hash=payload_sha256(payload),
            context=normalize_context(context),
        )

    def verify(
        self,
        *,
        envelope: SignatureEnvelope,
        payload: bytes,
        context: dict[str, str],
    ) -> SignatureVerificationResult:
        reasons: list[str] = []
        if envelope.schema_version != "1.0":
            reasons.append("signature_envelope_schema_invalid")
        if envelope.algorithm != "ed25519-local":
            reasons.append("signature_algorithm_unsupported")
        if envelope.key_version < 1:
            reasons.append("signature_key_version_invalid")
        if envelope.payload_hash != payload_sha256(payload):
            reasons.append("signature_payload_hash_mismatch")
        if envelope.context != normalize_context(context):
            reasons.append("signature_context_mismatch")
        seed = self.store.seed_for_verification(envelope.key_id)
        if seed is None:
            reasons.append("signature_key_unavailable_or_revoked")
        if reasons:
            return SignatureVerificationResult(False, envelope.key_id, envelope.key_version, tuple(reasons))
        try:
            public_key = Ed25519PrivateKey.from_private_bytes(seed).public_key()
            public_key.verify(
                b64url_decode(envelope.signature),
                signature_input_bytes(
                    key_purpose=envelope.key_purpose,
                    payload=payload,
                    context=normalize_context(context),
                ),
            )
        except (InvalidSignature, ValueError, TypeError):
            return SignatureVerificationResult(
                False,
                envelope.key_id,
                envelope.key_version,
                ("signature_invalid",),
            )
        return SignatureVerificationResult(
            True,
            envelope.key_id,
            envelope.key_version,
            ("signature_valid",),
        )


@dataclass(frozen=True)
class KeyManagementWarrantSigner:
    key_management: KeyManagementPort

    def sign(self, warrant: WarrantToken) -> WarrantToken:
        unsigned = warrant.model_copy(update={"signature": "unsigned"})
        envelope = self.key_management.sign(
            key_purpose=KEY_PURPOSE_WARRANT_SIGNING,
            payload=warrant_payload_bytes(unsigned),
            context=warrant_signature_context(unsigned),
            signed_at=unsigned.valid_from,
        )
        return warrant.model_copy(update={"signature": encode_warrant_signature_envelope(envelope)})


@dataclass(frozen=True)
class KeyManagementWarrantVerifier:
    key_management: KeyManagementPort

    def verify(self, warrant: WarrantToken) -> bool:
        envelope = decode_warrant_signature_envelope(warrant.signature)
        if envelope is None:
            return False
        unsigned = warrant.model_copy(update={"signature": "unsigned"})
        result = self.key_management.verify(
            envelope=envelope,
            payload=warrant_payload_bytes(unsigned),
            context=warrant_signature_context(unsigned),
        )
        return result.accepted


def warrant_signature_context(warrant: WarrantToken) -> dict[str, str]:
    return {
        "warrant_id": warrant.warrant_id,
        "claim_id": warrant.claim_id,
        "issuer": warrant.issuer,
        "tier": str(warrant.tier),
    }


def encode_warrant_signature_envelope(envelope: SignatureEnvelope) -> str:
    payload = json.dumps(envelope.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{SIGNATURE_PREFIX}:{b64url_encode(payload.encode('utf-8'))}"


def decode_warrant_signature_envelope(token: str) -> SignatureEnvelope | None:
    parts = token.split(":")
    if len(parts) != 2 or parts[0] != SIGNATURE_PREFIX:
        return None
    try:
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    try:
        return SignatureEnvelope.from_dict(payload)
    except (ValueError, TypeError):
        return None


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("local key-management timestamp must be timezone-aware")
    return value.astimezone(UTC)
