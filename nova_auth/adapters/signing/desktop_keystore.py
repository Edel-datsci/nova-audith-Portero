from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from nova_auth.application.key_management import (
    KeyDescriptor,
    SignatureEnvelope,
    SignatureVerificationResult,
    b64url_decode,
    b64url_encode,
    normalize_context,
    payload_sha256,
    signature_input_bytes,
)

KEYSTORE_METADATA_FILE = "keystore.json"
KEYSTORE_KEYS_DIR = "keys"
KEYSTORE_SCHEMA_VERSION = "1.0"
BACKUP_SCHEMA_VERSION = "1.0"
BACKEND_WINDOWS_DPAPI = "windows_dpapi"
BACKEND_LOCAL_DEV = "local_dev"
DESKTOP_SIGNING_ALGORITHM = "ed25519-desktop"
KEY_STATUS_ACTIVE = "active"
KEY_STATUS_RETIRED = "retired_verify_only"
KEY_STATUS_REVOKED = "revoked"
MIN_BACKUP_PASSWORD_LENGTH = 12
BACKUP_KDF_ITERATIONS = 600_000
_DPAPI_ENTROPY = b"nova-auth-desktop-keystore-v1"
_LOCAL_DEV_PREFIX = b"NOVA-AUTH-LOCAL-DEV-UNPROTECTED:"
KEYSTORE_BACKEND_ENV = "NOVA_AUTH_DESKTOP_KEYSTORE_BACKEND"


class DesktopKeystoreError(RuntimeError):
    """Desktop keystore failed closed."""


class PrivateKeyProtector(Protocol):
    backend_name: str
    os_bound: bool

    def protect(self, data: bytes) -> bytes: ...

    def unprotect(self, blob: bytes) -> bytes: ...


@dataclass(frozen=True)
class WindowsDpapiProtector:
    """Protects private key material with Windows DPAPI for the current user.

    DPAPI blobs are integrity protected and bound to the Windows user profile: another
    user (or a tampered blob) fails to decrypt, which the keystore treats as fail-closed.
    """

    backend_name: str = BACKEND_WINDOWS_DPAPI
    os_bound: bool = True

    def __post_init__(self) -> None:
        if os.name != "nt":
            raise DesktopKeystoreError("windows_dpapi_unavailable_on_platform")

    def protect(self, data: bytes) -> bytes:
        return _dpapi_call(data, _DPAPI_ENTROPY, protect=True)

    def unprotect(self, blob: bytes) -> bytes:
        return _dpapi_call(blob, _DPAPI_ENTROPY, protect=False)


@dataclass(frozen=True)
class LocalDevProtector:
    """Explicit non-secure development protector.

    Never selected implicitly on Windows and never accepted by the commercial gate: the
    stored blob is plaintext with a marker prefix so leak scans always flag it.
    """

    backend_name: str = BACKEND_LOCAL_DEV
    os_bound: bool = False

    def protect(self, data: bytes) -> bytes:
        return _LOCAL_DEV_PREFIX + data

    def unprotect(self, blob: bytes) -> bytes:
        if not blob.startswith(_LOCAL_DEV_PREFIX):
            raise DesktopKeystoreError("local_dev_blob_malformed")
        return blob[len(_LOCAL_DEV_PREFIX):]


def resolve_desktop_keystore_backend(*, explicit: str | None = None) -> str:
    value = (explicit if explicit is not None else os.getenv(KEYSTORE_BACKEND_ENV, "")).strip().lower()
    if not value:
        return BACKEND_WINDOWS_DPAPI if os.name == "nt" else BACKEND_LOCAL_DEV
    if value not in {BACKEND_WINDOWS_DPAPI, BACKEND_LOCAL_DEV}:
        raise DesktopKeystoreError(f"unsupported_desktop_keystore_backend:{value}")
    return value


def build_protector(backend: str) -> PrivateKeyProtector:
    if backend == BACKEND_WINDOWS_DPAPI:
        return WindowsDpapiProtector()
    if backend == BACKEND_LOCAL_DEV:
        return LocalDevProtector()
    raise DesktopKeystoreError(f"unsupported_desktop_keystore_backend:{backend}")


@dataclass
class DesktopKeystore:
    """File-backed Ed25519 keystore for the desktop local profile.

    Layout under `root`:
      keystore.json        public metadata (key ids, public keys, statuses); no secrets.
      keys/<key_id>.bin    protector-encrypted private seed blob.

    Fail-closed rules: missing/corrupt metadata, backend mismatch, undecryptable blob,
    blob/metadata key mismatch, signing with non-active keys, verifying with revoked keys.
    """

    root: Path
    protector: PrivateKeyProtector
    _metadata: dict[str, Any] = field(default_factory=dict)

    # -- lifecycle ---------------------------------------------------------------

    @classmethod
    def initialize_if_missing(
        cls,
        root: str | Path,
        protector: PrivateKeyProtector,
        *,
        now: datetime | None = None,
    ) -> DesktopKeystore:
        path = Path(root)
        if (path / KEYSTORE_METADATA_FILE).exists():
            return cls.load(path, protector)
        return cls.create(path, protector, now=now)

    @classmethod
    def create(
        cls,
        root: str | Path,
        protector: PrivateKeyProtector,
        *,
        now: datetime | None = None,
    ) -> DesktopKeystore:
        path = Path(root)
        created_at = _utc(now)
        if (path / KEYSTORE_METADATA_FILE).exists():
            raise DesktopKeystoreError("keystore_already_initialized")
        (path / KEYSTORE_KEYS_DIR).mkdir(parents=True, exist_ok=True)
        store = cls(root=path, protector=protector, _metadata={
            "schema_version": KEYSTORE_SCHEMA_VERSION,
            "backend": protector.backend_name,
            "os_bound": protector.os_bound,
            "active_key_id": "",
            "updated_at": created_at.isoformat(),
            "keys": [],
        })
        key_id = store._generate_key(created_at)
        store._metadata["active_key_id"] = key_id
        store._write_metadata(created_at)
        return store

    @classmethod
    def load(cls, root: str | Path, protector: PrivateKeyProtector) -> DesktopKeystore:
        path = Path(root)
        metadata_file = path / KEYSTORE_METADATA_FILE
        if not metadata_file.is_file():
            raise DesktopKeystoreError("keystore_metadata_missing")
        try:
            metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DesktopKeystoreError("keystore_metadata_invalid") from exc
        if not isinstance(metadata, dict) or metadata.get("schema_version") != KEYSTORE_SCHEMA_VERSION:
            raise DesktopKeystoreError("keystore_metadata_schema_invalid")
        if metadata.get("backend") != protector.backend_name:
            raise DesktopKeystoreError("keystore_backend_mismatch")
        keys = metadata.get("keys")
        if not isinstance(keys, list) or not keys:
            raise DesktopKeystoreError("keystore_metadata_keys_invalid")
        store = cls(root=path, protector=protector, _metadata=metadata)
        active = store._key_record(str(metadata.get("active_key_id", "")))
        if active is None or active.get("status") != KEY_STATUS_ACTIVE:
            raise DesktopKeystoreError("keystore_active_key_invalid")
        # Fail closed at startup when the active private key cannot be decrypted or no
        # longer matches its public metadata (wrong user, tampered blob, swapped key).
        store.private_seed(str(metadata["active_key_id"]))
        return store

    # -- key operations ----------------------------------------------------------

    @property
    def backend_name(self) -> str:
        return str(self._metadata.get("backend", ""))

    @property
    def os_bound(self) -> bool:
        return bool(self._metadata.get("os_bound", False))

    @property
    def active_key_id(self) -> str:
        return str(self._metadata.get("active_key_id", ""))

    def key_records(self) -> list[dict[str, Any]]:
        return [dict(record) for record in self._metadata.get("keys", [])]

    def public_key_bytes(self, key_id: str) -> bytes:
        record = self._key_record(key_id)
        if record is None:
            raise DesktopKeystoreError("keystore_key_unknown")
        try:
            return b64url_decode(str(record.get("public_key", "")))
        except (ValueError, binascii.Error) as exc:
            raise DesktopKeystoreError("keystore_public_key_invalid") from exc

    def verification_allowed(self, key_id: str) -> bool:
        record = self._key_record(key_id)
        return record is not None and record.get("status") in {
            KEY_STATUS_ACTIVE,
            KEY_STATUS_RETIRED,
        }

    def private_seed(self, key_id: str) -> bytes:
        record = self._key_record(key_id)
        if record is None:
            raise DesktopKeystoreError("keystore_key_unknown")
        blob_path = self.root / KEYSTORE_KEYS_DIR / f"{key_id}.bin"
        if not blob_path.is_file():
            raise DesktopKeystoreError("keystore_private_key_blob_missing")
        try:
            payload_raw = self.protector.unprotect(blob_path.read_bytes())
        except DesktopKeystoreError:
            raise
        except Exception as exc:  # DPAPI/ctypes/OS errors collapse into fail-closed.
            raise DesktopKeystoreError("keystore_private_key_undecryptable") from exc
        try:
            payload = json.loads(payload_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DesktopKeystoreError("keystore_private_key_blob_malformed") from exc
        if payload.get("key_id") != key_id:
            raise DesktopKeystoreError("keystore_private_key_id_mismatch")
        try:
            seed = b64url_decode(str(payload.get("seed", "")))
        except (ValueError, binascii.Error) as exc:
            raise DesktopKeystoreError("keystore_private_key_blob_malformed") from exc
        if len(seed) != 32:
            raise DesktopKeystoreError("keystore_private_key_blob_malformed")
        derived_public = (
            Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
        )
        if derived_public != self.public_key_bytes(key_id):
            raise DesktopKeystoreError("keystore_public_key_mismatch")
        return seed

    def rotate(
        self,
        *,
        retire_previous: bool = True,
        rotated_at: datetime | None = None,
    ) -> tuple[str, str, list[str]]:
        now = _utc(rotated_at)
        old_key_id = self.active_key_id
        retired: list[str] = []
        if retire_previous:
            record = self._key_record(old_key_id)
            if record is None:
                raise DesktopKeystoreError("keystore_active_key_invalid")
            record["status"] = KEY_STATUS_RETIRED
            record["rotated_at"] = now.isoformat()
            retired.append(old_key_id)
        new_key_id = self._generate_key(now)
        self._metadata["active_key_id"] = new_key_id
        self._write_metadata(now)
        return old_key_id, new_key_id, retired

    def revoke_key(self, key_id: str, *, revoked_at: datetime | None = None) -> None:
        if key_id == self.active_key_id:
            raise DesktopKeystoreError("cannot_revoke_active_key_without_rotation")
        record = self._key_record(key_id)
        if record is None:
            raise DesktopKeystoreError("keystore_key_unknown")
        now = _utc(revoked_at)
        record["status"] = KEY_STATUS_REVOKED
        record["rotated_at"] = now.isoformat()
        self._write_metadata(now)

    def describe(self) -> dict[str, Any]:
        return {
            "schema_version": KEYSTORE_SCHEMA_VERSION,
            "backend": self.backend_name,
            "os_bound": self.os_bound,
            "active_key_id": self.active_key_id,
            "algorithm": DESKTOP_SIGNING_ALGORITHM,
            "key_count": len(self._metadata.get("keys", [])),
            "key_statuses": {
                str(record.get("key_id", "")): str(record.get("status", ""))
                for record in self._metadata.get("keys", [])
            },
            "private_key_plaintext": not self.os_bound,
            "production_ready": False,
            "desktop_smb_keystore_candidate": self.os_bound,
        }

    # -- encrypted backup / restore ------------------------------------------------

    def export_backup(
        self,
        backup_path: str | Path,
        password: str,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if len(password) < MIN_BACKUP_PASSWORD_LENGTH:
            raise DesktopKeystoreError("backup_password_too_short")
        created_at = _utc(now)
        salt = secrets.token_bytes(16)
        encryption_key = _derive_backup_key(password, salt)
        aesgcm = AESGCM(encryption_key)
        entries: list[dict[str, Any]] = []
        for record in self._metadata.get("keys", []):
            key_id = str(record.get("key_id", ""))
            seed = self.private_seed(key_id)
            nonce = secrets.token_bytes(12)
            entry = {
                "key_id": key_id,
                "algorithm": str(record.get("algorithm", DESKTOP_SIGNING_ALGORITHM)),
                "public_key": str(record.get("public_key", "")),
                "status": str(record.get("status", "")),
                "created_at": str(record.get("created_at", "")),
                "rotated_at": record.get("rotated_at"),
            }
            ciphertext = aesgcm.encrypt(
                nonce, seed, _backup_entry_aad(entry, self.active_key_id)
            )
            entry["nonce"] = b64url_encode(nonce)
            entry["ciphertext"] = b64url_encode(ciphertext)
            entries.append(entry)
        payload = {
            "schema_version": BACKUP_SCHEMA_VERSION,
            "backup_type": "nova_auth_desktop_keystore_backup",
            "created_at": created_at.isoformat(),
            "source_backend": self.backend_name,
            "active_key_id": self.active_key_id,
            "kdf": {
                "name": "pbkdf2_sha256",
                "iterations": BACKUP_KDF_ITERATIONS,
                "salt": b64url_encode(salt),
            },
            "encryption": "aes_256_gcm",
            "keys": entries,
            "production_ready": False,
        }
        target = Path(backup_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(target, json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return payload

    @classmethod
    def restore_backup(  # noqa: PLR0912
        cls,
        backup_path: str | Path,
        password: str,
        root: str | Path,
        protector: PrivateKeyProtector,
        *,
        now: datetime | None = None,
    ) -> DesktopKeystore:
        path = Path(root)
        if (path / KEYSTORE_METADATA_FILE).exists():
            raise DesktopKeystoreError("restore_target_already_initialized")
        try:
            payload = json.loads(Path(backup_path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DesktopKeystoreError("backup_file_invalid") from exc
        if (
            not isinstance(payload, dict)
            or payload.get("schema_version") != BACKUP_SCHEMA_VERSION
            or payload.get("backup_type") != "nova_auth_desktop_keystore_backup"
        ):
            raise DesktopKeystoreError("backup_file_schema_invalid")
        kdf = payload.get("kdf")
        if not isinstance(kdf, dict) or kdf.get("name") != "pbkdf2_sha256":
            raise DesktopKeystoreError("backup_kdf_unsupported")
        try:
            salt = b64url_decode(str(kdf.get("salt", "")))
            iterations = int(kdf.get("iterations", 0))
        except (ValueError, binascii.Error) as exc:
            raise DesktopKeystoreError("backup_kdf_invalid") from exc
        if iterations < 100_000 or len(salt) < 16:
            raise DesktopKeystoreError("backup_kdf_parameters_too_weak")
        encryption_key = _derive_backup_key(password, salt, iterations=iterations)
        aesgcm = AESGCM(encryption_key)

        entries = payload.get("keys")
        active_key_id = str(payload.get("active_key_id", ""))
        if not isinstance(entries, list) or not entries:
            raise DesktopKeystoreError("backup_contains_no_keys")
        restored_at = _utc(now)
        (path / KEYSTORE_KEYS_DIR).mkdir(parents=True, exist_ok=True)
        store = cls(root=path, protector=protector, _metadata={
            "schema_version": KEYSTORE_SCHEMA_VERSION,
            "backend": protector.backend_name,
            "os_bound": protector.os_bound,
            "active_key_id": "",
            "updated_at": restored_at.isoformat(),
            "keys": [],
        })
        for entry in entries:
            if not isinstance(entry, dict):
                raise DesktopKeystoreError("backup_key_entry_invalid")
            key_id = str(entry.get("key_id", ""))
            try:
                nonce = b64url_decode(str(entry.get("nonce", "")))
                ciphertext = b64url_decode(str(entry.get("ciphertext", "")))
                # The AAD binds status/public_key/active_key_id, so editing the plaintext
                # backup metadata (e.g. resurrecting a revoked key) breaks decryption.
                seed = aesgcm.decrypt(
                    nonce, ciphertext, _backup_entry_aad(entry, active_key_id)
                )
            except Exception as exc:  # wrong password or tampered backup -> fail closed
                raise DesktopKeystoreError("backup_decrypt_failed") from exc
            derived_public = (
                Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
            )
            if b64url_encode(derived_public) != str(entry.get("public_key", "")):
                raise DesktopKeystoreError("backup_public_key_mismatch")
            store._write_key_blob(key_id, seed, str(entry.get("created_at", "")))
            store._metadata["keys"].append(
                {
                    "key_id": key_id,
                    "algorithm": str(entry.get("algorithm", DESKTOP_SIGNING_ALGORITHM)),
                    "public_key": str(entry.get("public_key", "")),
                    "status": str(entry.get("status", "")),
                    "created_at": str(entry.get("created_at", "")),
                    "rotated_at": entry.get("rotated_at"),
                }
            )
        if store._key_record(active_key_id) is None:
            raise DesktopKeystoreError("backup_active_key_missing")
        store._metadata["active_key_id"] = active_key_id
        store._write_metadata(restored_at)
        return cls.load(path, protector)

    # -- internals -----------------------------------------------------------------

    def _generate_key(self, now: datetime) -> str:
        key_id = f"desktop-ed25519-{now.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(4)}"
        private_key = Ed25519PrivateKey.generate()
        seed = private_key.private_bytes_raw()
        public_key = private_key.public_key().public_bytes_raw()
        self._write_key_blob(key_id, seed, now.isoformat())
        self._metadata.setdefault("keys", []).append(
            {
                "key_id": key_id,
                "algorithm": DESKTOP_SIGNING_ALGORITHM,
                "public_key": b64url_encode(public_key),
                "status": KEY_STATUS_ACTIVE,
                "created_at": now.isoformat(),
                "rotated_at": None,
            }
        )
        return key_id

    def _write_key_blob(self, key_id: str, seed: bytes, created_at: str) -> None:
        blob_payload = json.dumps(
            {
                "schema_version": KEYSTORE_SCHEMA_VERSION,
                "key_id": key_id,
                "algorithm": DESKTOP_SIGNING_ALGORITHM,
                "seed": b64url_encode(seed),
                "created_at": created_at,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        blob_dir = self.root / KEYSTORE_KEYS_DIR
        blob_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write_bytes(blob_dir / f"{key_id}.bin", self.protector.protect(blob_payload))

    def _write_metadata(self, now: datetime) -> None:
        self._metadata["updated_at"] = now.isoformat()
        _atomic_write_text(
            self.root / KEYSTORE_METADATA_FILE,
            json.dumps(self._metadata, indent=2, sort_keys=True) + "\n",
        )

    def _key_record(self, key_id: str) -> dict[str, Any] | None:
        for record in self._metadata.get("keys", []):
            if isinstance(record, dict) and record.get("key_id") == key_id:
                return record
        return None


@dataclass(frozen=True)
class DesktopKeystoreKeyManagementAdapter:
    """KeyManagementPort implementation backed by the persistent desktop keystore.

    Signing always uses the active key's DPAPI-protected seed; verification only needs
    public metadata, so retired keys keep verifying old warrants and revoked keys do not.
    """

    keystore: DesktopKeystore
    production_ready: bool = False

    @property
    def backend_name(self) -> str:
        return self.keystore.backend_name

    def active_key(self, *, key_purpose: str) -> KeyDescriptor:
        reasons = ["desktop_keystore_smb_scope_not_enterprise_production"]
        if not self.keystore.os_bound:
            reasons.append("local_dev_backend_not_secure")
        return KeyDescriptor(
            schema_version="1.0",
            key_id=self.keystore.active_key_id,
            key_version=1,
            key_purpose=key_purpose,
            algorithm=DESKTOP_SIGNING_ALGORITHM,
            backend=self.keystore.backend_name,
            status="active",
            production_ready=False,
            reasons=tuple(reasons),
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
        seed = self.keystore.private_seed(descriptor.key_id)
        signature = Ed25519PrivateKey.from_private_bytes(seed).sign(
            signature_input_bytes(
                key_purpose=key_purpose,
                payload=payload,
                context=normalize_context(context),
            )
        )
        return SignatureEnvelope(
            schema_version="1.0",
            algorithm=DESKTOP_SIGNING_ALGORITHM,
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
        if envelope.algorithm != DESKTOP_SIGNING_ALGORITHM:
            reasons.append("signature_algorithm_unsupported")
        if envelope.key_version < 1:
            reasons.append("signature_key_version_invalid")
        if envelope.payload_hash != payload_sha256(payload):
            reasons.append("signature_payload_hash_mismatch")
        if envelope.context != normalize_context(context):
            reasons.append("signature_context_mismatch")
        if not self.keystore.verification_allowed(envelope.key_id):
            reasons.append("signature_key_unavailable_or_revoked")
        if reasons:
            return SignatureVerificationResult(
                False, envelope.key_id, envelope.key_version, tuple(reasons)
            )
        try:
            public_key = Ed25519PublicKey.from_public_bytes(
                self.keystore.public_key_bytes(envelope.key_id)
            )
            public_key.verify(
                b64url_decode(envelope.signature),
                signature_input_bytes(
                    key_purpose=envelope.key_purpose,
                    payload=payload,
                    context=normalize_context(context),
                ),
            )
        except (InvalidSignature, ValueError, TypeError, DesktopKeystoreError):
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


def find_secret_material_leaks(
    scan_roots: list[Path],
    secret_seeds: list[bytes],
) -> list[str]:
    """Return files that contain any private seed in raw/b64url/b64/hex form."""

    needles: list[bytes] = []
    for seed in secret_seeds:
        text_forms = (
            b64url_encode(seed),
            base64.urlsafe_b64encode(seed).decode("ascii"),
            base64.b64encode(seed).decode("ascii"),
            seed.hex(),
            seed.hex().upper(),
        )
        needles.append(seed)
        for form in dict.fromkeys(text_forms):
            needles.append(form.encode("ascii"))
            # Windows artifacts (event logs, registry exports) are often UTF-16LE.
            needles.append(form.encode("utf-16-le"))
    findings: list[str] = []
    for root in scan_roots:
        if root.is_file():
            candidates = [root]
        elif root.is_dir():
            candidates = sorted(path for path in root.rglob("*") if path.is_file())
        else:
            continue
        for candidate in candidates:
            try:
                content = candidate.read_bytes()
            except OSError:
                continue
            if any(needle in content for needle in needles):
                findings.append(str(candidate))
    return findings


def _backup_entry_aad(entry: dict[str, Any], active_key_id: str) -> bytes:
    material = {
        "active_key_id": active_key_id,
        "algorithm": str(entry.get("algorithm", "")),
        "created_at": str(entry.get("created_at", "")),
        "key_id": str(entry.get("key_id", "")),
        "public_key": str(entry.get("public_key", "")),
        "rotated_at": entry.get("rotated_at"),
        "status": str(entry.get("status", "")),
    }
    return json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _derive_backup_key(
    password: str,
    salt: bytes,
    *,
    iterations: int = BACKUP_KDF_ITERATIONS,
) -> bytes:
    kdf = PBKDF2HMAC(algorithm=SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def _dpapi_call(data: bytes, entropy: bytes, *, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    def _blob_in(raw: bytes) -> _DataBlob:
        buffer = ctypes.create_string_buffer(raw, len(raw))
        return _DataBlob(len(raw), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    data_in = _blob_in(data)
    entropy_in = _blob_in(entropy)
    data_out = _DataBlob()
    flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
    function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = function(
        ctypes.byref(data_in),
        None,
        ctypes.byref(entropy_in),
        None,
        None,
        flags,
        ctypes.byref(data_out),
    )
    if not ok:
        raise DesktopKeystoreError(
            "keystore_private_key_undecryptable" if not protect else "keystore_dpapi_protect_failed"
        )
    try:
        return ctypes.string_at(data_out.pbData, data_out.cbData)
    finally:
        kernel32.LocalFree(data_out.pbData)


def _atomic_write_text(path: Path, text: str) -> None:
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_bytes(data)
    os.replace(temp, path)


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("desktop keystore timestamp must be timezone-aware")
    return value.astimezone(UTC)
