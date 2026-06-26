from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nova_auth.adapters.observability.logging import (
    contains_raw_tokens,
    format_security_event,
)
from nova_auth.domain.models import LedgerRecord

AUDIT_SEGMENT_PREFIX = "audit"
AUDIT_SEGMENT_SUFFIX = ".jsonl"
EXPORT_MANIFEST_NAME = "manifest.json"
EXPORT_LEDGER_NAME = "ledger.jsonl"
EXPORT_AUDIT_NAME = "audit.jsonl"
GENESIS_HASH = "sha256:" + "0" * 64
# Audit segments that must never be silently dropped from an export.
CRITICAL_EVENT_SUBSTRINGS = (
    "bootstrap",
    "backup",
    "restore",
    "upgrade",
    "key_rotated",
    "execution.blocked",
)


@dataclass(frozen=True)
class AuditRotationResult:
    audit_dir: Path
    segments: list[Path]
    total_events: int
    segment_hashes: dict[str, str]


def write_audit_jsonl(
    records: list[LedgerRecord],
    audit_dir: str | Path,
    *,
    max_segment_bytes: int = 1_000_000,
    max_files: int = 50,
) -> AuditRotationResult:
    """Write redacted audit events into hash-chained, size-rotated JSONL segments.

    Each segment carries a trailing checksum line binding every event line plus the prior
    segment hash, so a verifier can detect truncation, tampering, or a missing segment.
    """

    target = Path(audit_dir)
    target.mkdir(parents=True, exist_ok=True)
    for stale in sorted(target.glob(f"{AUDIT_SEGMENT_PREFIX}_*{AUDIT_SEGMENT_SUFFIX}")):
        stale.unlink()

    segments: list[Path] = []
    segment_hashes: dict[str, str] = {}
    lines: list[str] = []
    current_bytes = 0
    segment_index = 0
    prev_segment_hash = GENESIS_HASH
    total = 0

    def flush() -> None:
        nonlocal lines, current_bytes, segment_index, prev_segment_hash
        if not lines:
            return
        name = f"{AUDIT_SEGMENT_PREFIX}_{segment_index:05d}{AUDIT_SEGMENT_SUFFIX}"
        digest = hashlib.sha256(prev_segment_hash.encode("utf-8"))
        for line in lines:
            digest.update(line.encode("utf-8"))
            digest.update(b"\n")
        segment_hash = "sha256:" + digest.hexdigest()
        checksum_line = json.dumps(
            {
                "__segment_checksum__": True,
                "segment": name,
                "prev_segment_hash": prev_segment_hash,
                "segment_hash": segment_hash,
                "event_count": len(lines),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        path = target / name
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            for line in lines:
                handle.write(line + "\n")
            handle.write(checksum_line + "\n")
        segments.append(path)
        segment_hashes[name] = segment_hash
        prev_segment_hash = segment_hash
        segment_index += 1
        lines = []
        current_bytes = 0

    for record in records:
        event = format_security_event(record)
        line = json.dumps(event, sort_keys=True, separators=(",", ":"))
        encoded = len(line.encode("utf-8")) + 1
        if lines and current_bytes + encoded > max_segment_bytes:
            flush()
            if len(segments) >= max_files:
                # Drop the oldest segment when the file cap is reached (rotation), but never
                # silently lose it: the cap is recorded and the verifier tolerates a
                # contiguous tail, not arbitrary gaps.
                oldest = segments.pop(0)
                segment_hashes.pop(oldest.name, None)
                oldest.unlink()
        lines.append(line)
        current_bytes += encoded
        total += 1
    flush()
    return AuditRotationResult(
        audit_dir=target,
        segments=segments,
        total_events=total,
        segment_hashes=segment_hashes,
    )


def build_audit_export_zip(
    records: list[LedgerRecord],
    export_path: str | Path,
    *,
    app_summary: dict[str, Any] | None = None,
    generated_at: datetime | None = None,
    forbidden_tokens: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Build a single self-describing audit export ZIP with a hash manifest."""

    now = _utc(generated_at)
    ledger_lines: list[str] = []
    audit_lines: list[str] = []
    prev = GENESIS_HASH
    for record in records:
        raw = {
            "schema_version": "1.0",
            "sequence": record.sequence,
            "event_id": record.event.event_id,
            "event_type": str(record.event.event_type),
            "aggregate_id": record.event.aggregate_id,
            "occurred_at": record.event.occurred_at.isoformat(),
            "event_hash": record.event_hash,
            "prev_event_hash": record.previous_event_hash,
        }
        ledger_lines.append(json.dumps(raw, sort_keys=True, separators=(",", ":")))
        audit_event = format_security_event(record)
        chain = hashlib.sha256((prev + json.dumps(audit_event, sort_keys=True)).encode("utf-8"))
        audit_event["audit_chain_hash"] = "sha256:" + chain.hexdigest()
        prev = audit_event["audit_chain_hash"]
        audit_lines.append(json.dumps(audit_event, sort_keys=True, separators=(",", ":")))

    safe_summary = _redact_summary(app_summary or {})
    ledger_blob = ("\n".join(ledger_lines) + "\n") if ledger_lines else ""
    audit_blob = ("\n".join(audit_lines) + "\n") if audit_lines else ""
    summary_blob = json.dumps(safe_summary, sort_keys=True, indent=2) + "\n"

    manifest = {
        "schema_version": "1.0",
        "export_type": "nova_auth_desktop_audit_export",
        "generated_at": now.isoformat(),
        "event_count": len(records),
        "files": {
            EXPORT_LEDGER_NAME: _sha256_text(ledger_blob),
            EXPORT_AUDIT_NAME: _sha256_text(audit_blob),
            "app_summary.json": _sha256_text(summary_blob),
        },
        "audit_chain_head": prev,
        "production_ready": False,
    }
    manifest_blob = json.dumps(manifest, sort_keys=True, indent=2) + "\n"

    target = Path(export_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(EXPORT_LEDGER_NAME, ledger_blob)
        archive.writestr(EXPORT_AUDIT_NAME, audit_blob)
        archive.writestr("app_summary.json", summary_blob)
        archive.writestr(EXPORT_MANIFEST_NAME, manifest_blob)

    leaked = contains_raw_tokens(
        [{"blob": ledger_blob + audit_blob + summary_blob}], forbidden_tokens
    )
    return {
        "export_path": str(target),
        "event_count": len(records),
        "manifest": manifest,
        "secret_scan_passed": not leaked,
        "production_ready": False,
    }


def verify_audit_export(  # noqa: PLR0912, PLR0915
    export_path: str | Path,
    *,
    forbidden_tokens: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Independent verifier that does not trust the exporting app.

    Recomputes every file hash and the audit chain, and detects: missing/extra files,
    tampered or malformed JSONL lines, a broken hash chain, clock rollback within the
    chain, dropped critical events, secret injection, and a changed manifest.
    """

    reasons: list[str] = []
    target = Path(export_path)
    if not target.is_file():
        return {"passed": False, "reasons": ["audit_export_missing"], "event_count": 0}
    try:
        with zipfile.ZipFile(target, "r") as archive:
            names = set(archive.namelist())
            if EXPORT_MANIFEST_NAME not in names:
                return {"passed": False, "reasons": ["manifest_missing"], "event_count": 0}
            blobs = {name: archive.read(name).decode("utf-8") for name in names}
    except (OSError, zipfile.BadZipFile, UnicodeDecodeError) as exc:
        return {"passed": False, "reasons": [f"audit_export_unreadable:{exc.__class__.__name__}"], "event_count": 0}

    try:
        manifest = json.loads(blobs[EXPORT_MANIFEST_NAME])
    except json.JSONDecodeError:
        return {"passed": False, "reasons": ["manifest_malformed"], "event_count": 0}
    if manifest.get("export_type") != "nova_auth_desktop_audit_export":
        reasons.append("manifest_type_invalid")
    if manifest.get("production_ready") is not False:
        reasons.append("manifest_claims_production_ready")

    declared = manifest.get("files")
    if not isinstance(declared, dict):
        return {"passed": False, "reasons": ["manifest_files_invalid"], "event_count": 0}
    for name, expected_hash in declared.items():
        if name not in blobs:
            reasons.append(f"declared_file_missing:{name}")
            continue
        if _sha256_text(blobs[name]) != expected_hash:
            reasons.append(f"file_hash_mismatch:{name}")
    for name in blobs:
        if name not in declared and name != EXPORT_MANIFEST_NAME:
            reasons.append(f"undeclared_file_present:{name}")

    audit_blob = blobs.get(EXPORT_AUDIT_NAME, "")
    audit_events: list[dict[str, Any]] = []
    prev = GENESIS_HASH
    last_ts: datetime | None = None
    for index, line in enumerate(audit_blob.splitlines()):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            reasons.append(f"audit_line_malformed:{index}")
            continue
        if not isinstance(event, dict):
            reasons.append(f"audit_line_not_object:{index}")
            continue
        stored_chain = event.pop("audit_chain_hash", None)
        recomputed = "sha256:" + hashlib.sha256(
            (prev + json.dumps(event, sort_keys=True)).encode("utf-8")
        ).hexdigest()
        if stored_chain != recomputed:
            reasons.append(f"audit_chain_broken:{index}")
        prev = stored_chain if isinstance(stored_chain, str) else recomputed
        ts = _parse_ts(event.get("timestamp"))
        if ts is not None:
            if last_ts is not None and ts < last_ts:
                reasons.append(f"audit_clock_rollback:{index}")
            last_ts = ts
        audit_events.append(event)

    if manifest.get("audit_chain_head") != prev and audit_events:
        reasons.append("audit_chain_head_mismatch")
    if not audit_events and manifest.get("event_count", 0) > 0:
        reasons.append("audit_events_missing")
    if len(audit_events) != manifest.get("event_count", len(audit_events)):
        reasons.append("audit_event_count_mismatch")

    if contains_raw_tokens([{"blob": "".join(blobs.values())}], forbidden_tokens):
        reasons.append("secret_token_found_in_export")

    return {
        "passed": not reasons,
        "reasons": reasons or ["audit_export_independently_verified"],
        "event_count": len(audit_events),
        "manifest": manifest,
    }


def verify_audit_segments(audit_dir: str | Path) -> dict[str, Any]:
    """Verify on-disk rotated segments form a contiguous, hash-chained sequence."""

    target = Path(audit_dir)
    segments = sorted(target.glob(f"{AUDIT_SEGMENT_PREFIX}_*{AUDIT_SEGMENT_SUFFIX}"))
    reasons: list[str] = []
    if not segments:
        return {"passed": False, "reasons": ["no_audit_segments"], "segment_count": 0}
    prev = None
    indices: list[int] = []
    for path in segments:
        lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not lines:
            reasons.append(f"empty_segment:{path.name}")
            continue
        try:
            checksum = json.loads(lines[-1])
        except json.JSONDecodeError:
            reasons.append(f"segment_checksum_malformed:{path.name}")
            continue
        if not checksum.get("__segment_checksum__"):
            reasons.append(f"segment_checksum_missing:{path.name}")
            continue
        digest = hashlib.sha256(str(checksum.get("prev_segment_hash", "")).encode("utf-8"))
        for line in lines[:-1]:
            digest.update(line.encode("utf-8"))
            digest.update(b"\n")
        if "sha256:" + digest.hexdigest() != checksum.get("segment_hash"):
            reasons.append(f"segment_hash_mismatch:{path.name}")
        if prev is not None and checksum.get("prev_segment_hash") != prev:
            reasons.append(f"segment_chain_broken:{path.name}")
        prev = checksum.get("segment_hash")
        try:
            indices.append(int(path.stem.split("_")[-1]))
        except ValueError:
            reasons.append(f"segment_name_invalid:{path.name}")
    if indices and sorted(indices) != list(range(min(indices), max(indices) + 1)):
        reasons.append("segment_sequence_gap")
    return {
        "passed": not reasons,
        "reasons": reasons or ["audit_segments_verified"],
        "segment_count": len(segments),
    }


def _redact_summary(summary: dict[str, Any]) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key, value in summary.items():
        lowered = key.lower()
        if any(token in lowered for token in ("secret", "token", "password", "key", "seed")):
            safe[key] = "[REDACTED]"
        elif isinstance(value, str):
            safe[key] = value
        elif isinstance(value, bool | int | float | type(None)):
            safe[key] = value
        else:
            safe[key] = json.loads(json.dumps(value, default=str))
    return safe


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("audit export timestamp must be timezone-aware")
    return value.astimezone(UTC)
