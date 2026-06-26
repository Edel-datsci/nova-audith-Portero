from __future__ import annotations

import base64
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from nova_auth.adapters.signing.signer import DEFAULT_KEY_ID, DEFAULT_KEY_SEED, SIGNATURE_PREFIX, warrant_payload_bytes
from nova_auth.domain.models import WarrantToken


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


@dataclass(frozen=True)
class LocalEd25519Verifier:
    key_id: str = DEFAULT_KEY_ID
    key_seed: bytes = DEFAULT_KEY_SEED

    def __post_init__(self) -> None:
        if len(self.key_seed) != 32:
            raise ValueError("Ed25519 seed must be exactly 32 bytes")

    @property
    def public_key(self) -> Ed25519PublicKey:
        return Ed25519PrivateKey.from_private_bytes(self.key_seed).public_key()

    def verify(self, warrant: WarrantToken) -> bool:
        parts = warrant.signature.split(":")
        if len(parts) != 3:
            return False
        prefix, key_id, encoded_signature = parts
        if prefix != SIGNATURE_PREFIX or key_id != self.key_id:
            return False
        try:
            signature = b64url_decode(encoded_signature)
            self.public_key.verify(signature, warrant_payload_bytes(warrant))
        except (InvalidSignature, ValueError, TypeError):
            return False
        return True
