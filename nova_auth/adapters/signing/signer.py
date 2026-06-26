from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nova_auth.domain.models import WarrantToken

DEFAULT_KEY_ID = "local-dev-ed25519-v1"
DEFAULT_KEY_SEED = hashlib.sha256(b"nova-auth-local-dev-ed25519-key-v1").digest()
SIGNATURE_PREFIX = "ed25519-local"


def warrant_payload_bytes(warrant: WarrantToken) -> bytes:
    """Canonical bytes for warrant signatures.

    The signature covers every warrant field except the signature itself. If tier, scope,
    caps, validity window, issuer, reviewer, artifact hashes, constraints, or synthetic flag
    are changed, verification fails.
    """

    payload: dict[str, Any] = warrant.model_dump(mode="json", exclude_none=True, exclude={"signature"})
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class LocalEd25519Signer:
    """Local MVP signer.

    Production must replace key_seed handling with KMS/HSM-backed key material and rotation.
    """

    key_id: str = DEFAULT_KEY_ID
    key_seed: bytes = DEFAULT_KEY_SEED

    def __post_init__(self) -> None:
        if len(self.key_seed) != 32:
            raise ValueError("Ed25519 seed must be exactly 32 bytes")

    @property
    def private_key(self) -> Ed25519PrivateKey:
        return Ed25519PrivateKey.from_private_bytes(self.key_seed)

    def sign(self, warrant: WarrantToken) -> WarrantToken:
        unsigned = warrant.model_copy(update={"signature": "unsigned"})
        signature = self.private_key.sign(warrant_payload_bytes(unsigned))
        token = f"{SIGNATURE_PREFIX}:{self.key_id}:{b64url_encode(signature)}"
        return warrant.model_copy(update={"signature": token})
