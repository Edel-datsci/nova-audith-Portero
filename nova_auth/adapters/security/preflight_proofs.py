from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

ProofLevel = Literal[
    "none",
    "config_only",
    "self_attested_rejected",
    "active_verified",
    "active_failed",
    "signed_artifact_verified",
    "artifact_invalid",
]


@dataclass(frozen=True)
class PreflightProofCheck:
    passed: bool
    proof_level: ProofLevel
    reasons: tuple[str, ...]
    evidence: tuple[str, ...]
    repo_implemented: bool = True
    active_infra_verified: bool = False
    blocked_by_missing_infra: bool = False


def sha256_file(path: str | Path) -> str:
    file_path = Path(path)
    digest = sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def canonical_json_for_signature(payload: dict[str, Any]) -> bytes:
    unsigned = {key: value for key, value in payload.items() if key != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_preflight_artifact(payload: dict[str, Any], private_key_pem: bytes) -> dict[str, Any]:
    key = load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("preflight artifact signing key must be Ed25519")
    unsigned = {key_name: value for key_name, value in payload.items() if key_name != "signature"}
    signature = key.sign(canonical_json_for_signature(unsigned))
    result = dict(unsigned)
    result["signature"] = "ed25519:" + base64.b64encode(signature).decode("ascii")
    return result


def verify_signed_preflight_artifact(
    *,
    artifact_path: str | Path | None,
    public_key_path: str | Path | None,
    expected_proof_type: str,
    now: datetime,
    max_age_seconds: int,
    required_subject_hashes: dict[str, str] | None = None,
) -> PreflightProofCheck:
    if artifact_path is None or not str(artifact_path).strip():
        return PreflightProofCheck(False, "none", (f"{expected_proof_type}_proof_artifact_missing",), ())
    if public_key_path is None or not str(public_key_path).strip():
        return PreflightProofCheck(False, "artifact_invalid", ("trusted_ci_public_key_missing",), (str(artifact_path),))
    artifact = Path(artifact_path)
    public_key_file = Path(public_key_path)
    evidence = [str(artifact), str(public_key_file)]
    if not artifact.exists():
        return PreflightProofCheck(False, "none", (f"{expected_proof_type}_proof_artifact_missing",), tuple(evidence))
    if not public_key_file.exists():
        return PreflightProofCheck(False, "artifact_invalid", ("trusted_ci_public_key_missing",), tuple(evidence))
    try:
        payload = json.loads(artifact.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return PreflightProofCheck(False, "artifact_invalid", ("proof_artifact_malformed_json",), tuple(evidence))
    reasons: list[str] = []
    if payload.get("schema_version") != "1.0":
        reasons.append("proof_schema_version_invalid")
    if payload.get("proof_type") != expected_proof_type:
        reasons.append("proof_type_mismatch")
    if payload.get("passed") is not True:
        reasons.append("proof_did_not_pass")
    generated_at = _parse_datetime(payload.get("generated_at"))
    if generated_at is None:
        reasons.append("proof_generated_at_invalid")
    else:
        age = abs((_utc(now) - generated_at).total_seconds())
        if age > max_age_seconds:
            reasons.append("proof_artifact_expired")
    signature = payload.get("signature")
    if not isinstance(signature, str) or not signature.startswith("ed25519:"):
        reasons.append("proof_signature_missing_or_malformed")
    else:
        try:
            key_raw = load_pem_public_key(public_key_file.read_bytes())
            if not isinstance(key_raw, Ed25519PublicKey):
                reasons.append("trusted_ci_public_key_not_ed25519")
            else:
                key_raw.verify(base64.b64decode(signature.removeprefix("ed25519:")), canonical_json_for_signature(payload))
        except (ValueError, InvalidSignature):
            reasons.append("proof_signature_invalid")
    subject_hashes = payload.get("subject_hashes")
    if required_subject_hashes:
        if not isinstance(subject_hashes, dict):
            reasons.append("proof_subject_hashes_missing")
        else:
            for subject_path, expected_hash in required_subject_hashes.items():
                observed = subject_hashes.get(subject_path)
                if observed != expected_hash:
                    reasons.append(f"proof_subject_hash_mismatch_{_slug(subject_path)}")
    if reasons:
        return PreflightProofCheck(False, "artifact_invalid", tuple(reasons), tuple(evidence))
    return PreflightProofCheck(True, "signed_artifact_verified", (f"{expected_proof_type}_signed_artifact_verified",), tuple(evidence))


def build_unsigned_preflight_artifact(
    *,
    proof_type: str,
    passed: bool,
    generated_at: datetime,
    evidence: list[str],
    subject_hashes: dict[str, str] | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "proof_type": proof_type,
        "passed": passed,
        "generated_at": _utc(generated_at).isoformat(),
        "evidence": evidence,
        "subject_hashes": subject_hashes or {},
        "details": details or {},
    }


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("preflight proof timestamp must be timezone-aware")
    return value.astimezone(UTC)


def _slug(value: str) -> str:
    return "".join(char.lower() if char.isalnum() else "_" for char in value).strip("_")[:64]
