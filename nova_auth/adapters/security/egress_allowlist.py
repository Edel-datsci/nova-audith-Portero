from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

EGRESS_ALLOWLIST_FILE = "egress_allowlist.json"
EGRESS_PROFILE_NONE = "none"
EGRESS_PROFILE_CONNECTORS = "connectors_allowlisted"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_PORTS = {"https": 443, "http": 80}


@dataclass(frozen=True)
class EgressEndpoint:
    scheme: str
    host: str
    port: int

    def key(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def to_dict(self) -> dict[str, object]:
        return {"scheme": self.scheme, "host": self.host, "port": self.port}


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    reason: str
    endpoint_key: str = ""


@dataclass
class EgressAllowlist:
    """Deny-by-default egress control for connectors (AD-1).

    The desktop core never needs the network; connectors do. Every outbound URL must
    resolve to an endpoint the owner explicitly approved (scheme+host+port). An empty
    allowlist denies everything. Non-loopback egress must be HTTPS; HTTP is permitted
    only to loopback (self-hosted hooks / local testing). No wildcards, no suffix
    matching — an exact endpoint match or it fails closed.
    """

    endpoints: dict[str, EgressEndpoint]

    @classmethod
    def empty(cls) -> EgressAllowlist:
        return cls(endpoints={})

    @classmethod
    def from_endpoints(cls, endpoints: list[EgressEndpoint]) -> EgressAllowlist:
        return cls(endpoints={endpoint.key(): endpoint for endpoint in endpoints})

    @classmethod
    def load(cls, path: str | Path) -> EgressAllowlist:
        file_path = Path(path)
        if not file_path.is_file():
            return cls.empty()
        try:
            payload = json.loads(file_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            # A corrupt allowlist must not silently widen access: deny everything.
            return cls.empty()
        entries = payload.get("endpoints") if isinstance(payload, dict) else None
        if not isinstance(entries, list):
            return cls.empty()
        endpoints: list[EgressEndpoint] = []
        for entry in entries:
            normalized = _normalize_entry(entry)
            if normalized is not None:
                endpoints.append(normalized)
        return cls.from_endpoints(endpoints)

    def profile(self) -> str:
        return EGRESS_PROFILE_CONNECTORS if self.endpoints else EGRESS_PROFILE_NONE

    def check(self, url: str) -> EgressDecision:
        parsed = urlsplit(url.strip())
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        if scheme not in DEFAULT_PORTS:
            return EgressDecision(False, "egress_scheme_not_allowed")
        if not host:
            return EgressDecision(False, "egress_host_missing")
        port = parsed.port or DEFAULT_PORTS[scheme]
        is_loopback = host in LOOPBACK_HOSTS
        if scheme == "http" and not is_loopback:
            return EgressDecision(False, "egress_plaintext_http_only_for_loopback")
        if not self.endpoints:
            return EgressDecision(False, "egress_allowlist_empty_deny_all")
        endpoint = EgressEndpoint(scheme=scheme, host=host, port=port)
        if endpoint.key() not in self.endpoints:
            return EgressDecision(False, "egress_endpoint_not_in_allowlist", endpoint.key())
        return EgressDecision(True, "egress_endpoint_allowed", endpoint.key())

    def manifest(self, *, generated_at: datetime | None = None) -> dict[str, object]:
        now = generated_at or datetime.now(UTC)
        endpoints = [self.endpoints[key].to_dict() for key in sorted(self.endpoints)]
        material = json.dumps(endpoints, sort_keys=True, separators=(",", ":"))
        return {
            "schema_version": "1.0",
            "egress_profile": self.profile(),
            "generated_at": now.isoformat(),
            "endpoint_count": len(endpoints),
            "endpoints": endpoints,
            "allowlist_sha256": "sha256:" + hashlib.sha256(material.encode("utf-8")).hexdigest(),
        }

    def save(self, path: str | Path, *, generated_at: datetime | None = None) -> dict[str, object]:
        manifest = self.manifest(generated_at=generated_at)
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return manifest


def _normalize_entry(entry: object) -> EgressEndpoint | None:
    if not isinstance(entry, dict):
        return None
    scheme = str(entry.get("scheme", "")).lower()
    host = str(entry.get("host", "")).lower()
    if scheme not in DEFAULT_PORTS or not host or "*" in host:
        return None
    raw_port = entry.get("port", DEFAULT_PORTS[scheme])
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return None
    if port < 1 or port > 65535:
        return None
    return EgressEndpoint(scheme=scheme, host=host, port=port)
