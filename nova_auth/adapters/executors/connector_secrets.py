from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

CONNECTOR_SECRETS_FILE = "connector_secrets.bin"


class ConnectorSecretError(RuntimeError):
    """Connector secret storage failed closed."""


class SecretProtector(Protocol):
    backend_name: str
    os_bound: bool

    def protect(self, data: bytes) -> bytes: ...

    def unprotect(self, blob: bytes) -> bytes: ...


@dataclass
class ConnectorSecretStore:
    """Per-connector HMAC secrets, encrypted at rest with the 38D DPAPI protector.

    Connector credentials never live in config files or the ledger; they are stored only
    as a protector-encrypted blob in the connectors directory, in the same user-bound
    trust domain as the signing keystore. The plaintext secret exists only transiently in
    memory while signing an outbound request.
    """

    path: Path
    protector: SecretProtector

    @classmethod
    def open(cls, connectors_dir: str | Path, protector: SecretProtector) -> ConnectorSecretStore:
        root = Path(connectors_dir)
        root.mkdir(parents=True, exist_ok=True)
        return cls(path=root / CONNECTOR_SECRETS_FILE, protector=protector)

    def _read_all(self) -> dict[str, str]:
        if not self.path.is_file():
            return {}
        try:
            decrypted = self.protector.unprotect(self.path.read_bytes())
            payload = json.loads(decrypted.decode("utf-8"))
        except Exception as exc:  # corrupt/foreign blob -> fail closed
            raise ConnectorSecretError("connector_secret_store_undecryptable") from exc
        if not isinstance(payload, dict):
            raise ConnectorSecretError("connector_secret_store_malformed")
        return {str(k): str(v) for k, v in payload.items()}

    def _write_all(self, secrets: dict[str, str]) -> None:
        blob = self.protector.protect(
            json.dumps(secrets, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        temp = self.path.with_suffix(self.path.suffix + ".tmp")
        temp.write_bytes(blob)
        os.replace(temp, self.path)

    def set_secret(self, connector_id: str, secret: bytes) -> None:
        if not connector_id:
            raise ConnectorSecretError("connector_id_required")
        if len(secret) < 16:
            raise ConnectorSecretError("connector_secret_too_short")
        secrets = self._read_all()
        secrets[connector_id] = base64.b64encode(secret).decode("ascii")
        self._write_all(secrets)

    def get_secret(self, connector_id: str) -> bytes:
        secrets = self._read_all()
        encoded = secrets.get(connector_id)
        if encoded is None:
            raise ConnectorSecretError(f"connector_secret_missing:{connector_id}")
        try:
            return base64.b64decode(encoded)
        except (ValueError, TypeError) as exc:
            raise ConnectorSecretError("connector_secret_malformed") from exc

    def has_secret(self, connector_id: str) -> bool:
        return connector_id in self._read_all()

    def connector_ids(self) -> list[str]:
        return sorted(self._read_all().keys())
