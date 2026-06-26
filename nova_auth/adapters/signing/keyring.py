from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from threading import RLock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

from nova_auth.adapters.signing.signer import SIGNATURE_PREFIX, b64url_encode, warrant_payload_bytes
from nova_auth.adapters.signing.verifier import b64url_decode
from nova_auth.domain.models import WarrantToken


@dataclass(frozen=True)
class KeyRecord:
    key_id: str
    seed: bytes
    status: str
    created_at: datetime
    retired_at: datetime | None = None


@dataclass
class RotatingEd25519KeyStore:
    """In-memory keyring for MVP hardening tests.

    Production replacement: KMS/HSM-backed keys, explicit key policy, audit trail,
    envelope encryption and out-of-band break-glass procedures.
    """

    initial_key_id: str = "local-dev-ed25519-v1"
    initial_seed: bytes = hashlib.sha256(b"nova-auth-local-dev-ed25519-key-v1").digest()
    _keys: dict[str, KeyRecord] = field(init=False, default_factory=dict)
    _active_key_id: str = field(init=False)
    _lock: RLock = field(init=False, default_factory=RLock)

    def __post_init__(self) -> None:
        if len(self.initial_seed) != 32:
            raise ValueError("Ed25519 seed must be exactly 32 bytes")
        now = datetime(2026, 6, 8, tzinfo=UTC)
        self._keys[self.initial_key_id] = KeyRecord(
            key_id=self.initial_key_id,
            seed=self.initial_seed,
            status="active",
            created_at=now,
        )
        self._active_key_id = self.initial_key_id

    @property
    def active_key_id(self) -> str:
        with self._lock:
            return self._active_key_id

    def records(self) -> list[KeyRecord]:
        with self._lock:
            return sorted(self._keys.values(), key=lambda item: item.created_at)

    def rotate(self, *, retire_previous: bool = True, rotated_at: datetime | None = None) -> tuple[str, str, list[str]]:
        with self._lock:
            now = _utc(rotated_at)
            old_key_id = self._active_key_id
            key_id = f"local-dev-ed25519-{now.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3)}"
            seed = secrets.token_bytes(32)
            retired: list[str] = []
            if retire_previous:
                old = self._keys[old_key_id]
                self._keys[old_key_id] = KeyRecord(
                    key_id=old.key_id,
                    seed=old.seed,
                    status="retired_verify_only",
                    created_at=old.created_at,
                    retired_at=now,
                )
                retired.append(old_key_id)
            self._keys[key_id] = KeyRecord(key_id=key_id, seed=seed, status="active", created_at=now)
            self._active_key_id = key_id
            return old_key_id, key_id, retired

    def revoke_key(self, key_id: str, *, revoked_at: datetime | None = None) -> None:
        with self._lock:
            if key_id not in self._keys:
                raise KeyError(key_id)
            if key_id == self._active_key_id:
                raise ValueError("cannot revoke active signing key without first rotating")
            now = _utc(revoked_at)
            old = self._keys[key_id]
            self._keys[key_id] = KeyRecord(
                key_id=old.key_id,
                seed=old.seed,
                status="revoked",
                created_at=old.created_at,
                retired_at=now,
            )

    def active_seed(self) -> bytes:
        with self._lock:
            return self._keys[self._active_key_id].seed

    def seed_for_verification(self, key_id: str) -> bytes | None:
        with self._lock:
            record = self._keys.get(key_id)
            if record is None or record.status == "revoked":
                return None
            return record.seed


@dataclass(frozen=True)
class RotatingEd25519Signer:
    store: RotatingEd25519KeyStore

    def sign(self, warrant: WarrantToken) -> WarrantToken:
        unsigned = warrant.model_copy(update={"signature": "unsigned"})
        private_key = Ed25519PrivateKey.from_private_bytes(self.store.active_seed())
        signature = private_key.sign(warrant_payload_bytes(unsigned))
        token = f"{SIGNATURE_PREFIX}:{self.store.active_key_id}:{b64url_encode(signature)}"
        return warrant.model_copy(update={"signature": token})


@dataclass(frozen=True)
class RotatingEd25519Verifier:
    store: RotatingEd25519KeyStore

    def verify(self, warrant: WarrantToken) -> bool:
        parts = warrant.signature.split(":")
        if len(parts) != 3:
            return False
        prefix, key_id, encoded_signature = parts
        if prefix != SIGNATURE_PREFIX:
            return False
        seed = self.store.seed_for_verification(key_id)
        if seed is None:
            return False
        try:
            public_key = Ed25519PrivateKey.from_private_bytes(seed).public_key()
            public_key.verify(b64url_decode(encoded_signature), warrant_payload_bytes(warrant))
        except (InvalidSignature, ValueError, TypeError):
            return False
        return True


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("keyring timestamp must be timezone-aware")
    return value.astimezone(UTC)
