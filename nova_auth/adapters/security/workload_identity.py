from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import unquote

from cryptography import x509
from cryptography.x509.oid import NameOID

from nova_auth.adapters.security.preflight_proofs import (
    PreflightProofCheck,
    verify_signed_preflight_artifact,
)

ServiceIdentityMode = Literal["none", "hmac_shared_secret", "mtls_cert", "spiffe", "mesh"]

PRODUCTION_CAPABLE_SERVICE_IDENTITY_MODES = frozenset({"mtls_cert", "spiffe", "mesh"})
DEFAULT_MTLS_CLIENT_CERT_HEADER = "x-forwarded-client-cert"
DEFAULT_WORKLOAD_IDENTITY_HEADER = "x-nova-workload-identity"


@dataclass(frozen=True)
class WorkloadIdentityConfig:
    mode: ServiceIdentityMode
    allowed_service_ids: tuple[str, ...]
    mtls_client_cert_header: str = DEFAULT_MTLS_CLIENT_CERT_HEADER
    workload_identity_header: str = DEFAULT_WORKLOAD_IDENTITY_HEADER
    trusted_proxy_header: str = ""
    trusted_proxy_value: str = ""
    spiffe_allowed_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class WorkloadIdentityVerification:
    accepted: bool
    service_id: str | None
    identity: str | None
    reasons: tuple[str, ...]


def is_production_capable_service_identity_mode(mode: str) -> bool:
    return mode in PRODUCTION_CAPABLE_SERVICE_IDENTITY_MODES


def verify_workload_identity_headers(
    *,
    config: WorkloadIdentityConfig,
    headers: Mapping[str, str],
    now: datetime | None = None,
) -> WorkloadIdentityVerification:
    if config.mode not in PRODUCTION_CAPABLE_SERVICE_IDENTITY_MODES:
        return WorkloadIdentityVerification(
            False,
            None,
            None,
            ("workload_identity_mode_not_production_capable",),
        )
    normalized = {key.lower(): value for key, value in headers.items()}
    proxy_header = config.trusted_proxy_header.strip().lower()
    proxy_value = config.trusted_proxy_value.strip()
    if not proxy_header or not proxy_value:
        return WorkloadIdentityVerification(
            False,
            None,
            None,
            ("trusted_identity_ingress_not_configured",),
        )
    if normalized.get(proxy_header, "").strip() != proxy_value:
        return WorkloadIdentityVerification(
            False,
            None,
            None,
            ("untrusted_identity_header_source",),
        )
    if config.mode == "mtls_cert":
        return verify_mtls_client_certificate(
            certificate_header=normalized.get(config.mtls_client_cert_header.lower(), ""),
            allowed_service_ids=config.allowed_service_ids,
            now=now,
        )
    identity = normalized.get(config.workload_identity_header.lower(), "").strip()
    return verify_spiffe_or_mesh_identity(
        mode=config.mode,
        identity=identity,
        allowed_spiffe_ids=config.spiffe_allowed_ids,
    )


def verify_mtls_client_certificate(
    *,
    certificate_header: str,
    allowed_service_ids: tuple[str, ...],
    now: datetime | None = None,
) -> WorkloadIdentityVerification:
    if not certificate_header.strip():
        return WorkloadIdentityVerification(False, None, None, ("mtls_client_cert_missing",))
    certificate = _parse_certificate_header(certificate_header)
    if certificate is None:
        return WorkloadIdentityVerification(False, None, None, ("mtls_client_cert_invalid",))
    current = _utc(now)
    not_before = _cert_not_before(certificate)
    not_after = _cert_not_after(certificate)
    reasons: list[str] = []
    if current < not_before:
        reasons.append("mtls_client_cert_not_yet_valid")
    if current > not_after:
        reasons.append("mtls_client_cert_expired")
    identities = _certificate_identities(certificate)
    service_id = _match_allowed_service_id(identities, allowed_service_ids)
    if service_id is None:
        reasons.append("mtls_client_cert_service_id_not_allowed")
    if reasons:
        return WorkloadIdentityVerification(False, service_id, None, tuple(reasons))
    return WorkloadIdentityVerification(
        True,
        service_id,
        service_id,
        ("mtls_client_cert_verified",),
    )


def verify_spiffe_or_mesh_identity(
    *,
    mode: ServiceIdentityMode,
    identity: str,
    allowed_spiffe_ids: tuple[str, ...],
) -> WorkloadIdentityVerification:
    if mode not in {"spiffe", "mesh"}:
        return WorkloadIdentityVerification(False, None, None, ("workload_identity_mode_invalid",))
    if not identity:
        return WorkloadIdentityVerification(False, None, None, ("workload_identity_missing",))
    if identity not in allowed_spiffe_ids:
        return WorkloadIdentityVerification(
            False,
            None,
            identity,
            ("workload_identity_not_allowed",),
        )
    return WorkloadIdentityVerification(
        True,
        _service_id_from_spiffe(identity),
        identity,
        (f"{mode}_workload_identity_verified",),
    )


def verify_signed_workload_identity_artifact(  # noqa: PLR0913
    *,
    artifact_path: str | Path | None,
    public_key_path: str | Path | None,
    expected_mode: ServiceIdentityMode,
    allowed_service_ids: tuple[str, ...],
    allowed_spiffe_ids: tuple[str, ...],
    now: datetime,
    max_age_seconds: int,
) -> PreflightProofCheck:
    generic = verify_signed_preflight_artifact(
        artifact_path=artifact_path,
        public_key_path=public_key_path,
        expected_proof_type="service_identity_challenge",
        now=now,
        max_age_seconds=max_age_seconds,
    )
    if not generic.passed:
        return generic
    payload = _read_artifact_payload(artifact_path)
    if payload is None:
        return PreflightProofCheck(
            False,
            "artifact_invalid",
            ("proof_artifact_malformed_json",),
            generic.evidence,
        )
    details = payload.get("details")
    if not isinstance(details, dict):
        return PreflightProofCheck(
            False,
            "artifact_invalid",
            ("service_identity_artifact_details_missing",),
            generic.evidence,
        )
    reasons: list[str] = []
    artifact_mode = details.get("service_identity_mode")
    if artifact_mode != expected_mode:
        reasons.append("service_identity_artifact_mode_mismatch")
    if not is_production_capable_service_identity_mode(str(artifact_mode)):
        reasons.append("service_identity_artifact_mode_not_production_capable")
    if details.get("trusted_ingress_verified") is not True:
        reasons.append("service_identity_trusted_ingress_not_verified")
    service_id = details.get("service_id")
    spiffe_id = details.get("spiffe_id")
    if expected_mode == "mtls_cert":
        if service_id not in allowed_service_ids:
            reasons.append("service_identity_artifact_service_id_not_allowed")
    elif expected_mode in {"spiffe", "mesh"} and spiffe_id not in allowed_spiffe_ids:
        reasons.append("service_identity_artifact_spiffe_id_not_allowed")
    if reasons:
        return PreflightProofCheck(False, "artifact_invalid", tuple(reasons), generic.evidence)
    return generic


def _parse_certificate_header(value: str) -> x509.Certificate | None:
    normalized = unquote(value).replace("\\n", "\n").strip()
    if "-----BEGIN CERTIFICATE-----" not in normalized:
        return None
    start = normalized.find("-----BEGIN CERTIFICATE-----")
    end = normalized.find("-----END CERTIFICATE-----")
    if end == -1:
        return None
    pem = normalized[start : end + len("-----END CERTIFICATE-----")]
    try:
        return x509.load_pem_x509_certificate(pem.encode("utf-8"))
    except ValueError:
        return None


def _certificate_identities(certificate: x509.Certificate) -> set[str]:
    identities: set[str] = set()
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        san = None
    if san is not None:
        identities.update(str(item) for item in san.get_values_for_type(x509.DNSName))
        identities.update(
            str(item) for item in san.get_values_for_type(x509.UniformResourceIdentifier)
        )
    for attribute in certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        if attribute.value:
            identities.add(str(attribute.value))
    return identities


def _match_allowed_service_id(
    identities: set[str],
    allowed_service_ids: tuple[str, ...],
) -> str | None:
    for service_id in allowed_service_ids:
        if service_id in identities:
            return service_id
        if any(identity.endswith(f"/{service_id}") for identity in identities):
            return service_id
    return None


def _service_id_from_spiffe(identity: str) -> str:
    return identity.rstrip("/").rsplit("/", maxsplit=1)[-1]


def _cert_not_before(certificate: x509.Certificate) -> datetime:
    value = getattr(certificate, "not_valid_before_utc", None)
    if value is not None:
        return value
    return certificate.not_valid_before.replace(tzinfo=UTC)


def _cert_not_after(certificate: x509.Certificate) -> datetime:
    value = getattr(certificate, "not_valid_after_utc", None)
    if value is not None:
        return value
    return certificate.not_valid_after.replace(tzinfo=UTC)


def _read_artifact_payload(path: str | Path | None) -> dict[str, object] | None:
    if path is None or not str(path).strip():
        return None
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("workload identity timestamp must be timezone-aware")
    return value.astimezone(UTC)
