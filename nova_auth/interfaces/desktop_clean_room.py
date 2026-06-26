from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nova_auth.interfaces.desktop_distribution import ENV_KEYS_TO_CLEAR_FOR_SMOKE


@dataclass(frozen=True)
class DesktopCleanRoomSmokeResult:
    passed: bool
    proof_level: str
    checked_at: datetime
    source_dist_dir: str
    clean_room_dir: str
    clean_room_parent: str
    clean_room_copy_created: bool
    clean_room_root_outside_repo: bool
    verify_cmd_exit_code: int
    verify_cmd_timed_out: bool
    clean_room_smoke_passed: bool
    runtime_import_from_clean_room: bool
    slm_manifest_from_clean_room: bool
    checksums_verified: bool
    manifest_verified: bool
    no_repo_path_dependency: bool
    embedded_slm_assets_verified: bool
    artifact_file_count: int
    artifact_mutation_detected: bool
    forbidden_path_verified: bool
    forbidden_path_verify_exit_code: int
    external_pc_verified: bool
    production_ready: bool
    desktop_release_ready: bool
    production_status: str
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()
    clean_room_removed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "proof_level": self.proof_level,
            "checked_at": self.checked_at.isoformat(),
            "source_dist_dir": self.source_dist_dir,
            "clean_room_dir": self.clean_room_dir,
            "clean_room_parent": self.clean_room_parent,
            "clean_room_copy_created": self.clean_room_copy_created,
            "clean_room_root_outside_repo": self.clean_room_root_outside_repo,
            "verify_cmd_exit_code": self.verify_cmd_exit_code,
            "verify_cmd_timed_out": self.verify_cmd_timed_out,
            "clean_room_smoke_passed": self.clean_room_smoke_passed,
            "runtime_import_from_clean_room": self.runtime_import_from_clean_room,
            "slm_manifest_from_clean_room": self.slm_manifest_from_clean_room,
            "checksums_verified": self.checksums_verified,
            "manifest_verified": self.manifest_verified,
            "no_repo_path_dependency": self.no_repo_path_dependency,
            "embedded_slm_assets_verified": self.embedded_slm_assets_verified,
            "artifact_file_count": self.artifact_file_count,
            "artifact_mutation_detected": self.artifact_mutation_detected,
            "forbidden_path_verified": self.forbidden_path_verified,
            "forbidden_path_verify_exit_code": self.forbidden_path_verify_exit_code,
            "external_pc_verified": self.external_pc_verified,
            "production_ready": self.production_ready,
            "desktop_release_ready": self.desktop_release_ready,
            "production_status": self.production_status,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
            "clean_room_removed": self.clean_room_removed,
        }


def run_desktop_clean_room_smoke(  # noqa: PLR0913
    *,
    source_dist_dir: str | Path = Path("dist") / "nova-auth-desktop",
    clean_parent: str | Path | None = None,
    repo_root: str | Path = ".",
    keep_artifacts: bool = False,
    checked_at: datetime | None = None,
    timeout_seconds: int = 240,
    forbidden_path_markers: tuple[str, ...] | None = None,
) -> DesktopCleanRoomSmokeResult:
    now = _utc(checked_at)
    source_dist = Path(source_dist_dir).resolve()
    repo = Path(repo_root).resolve()
    forbidden_markers = forbidden_path_markers if forbidden_path_markers is not None else (str(repo),)
    reasons: list[str] = []
    evidence: list[str] = []
    copy_created = False
    clean_dir = _clean_room_dir(clean_parent)
    clean_parent_path = clean_dir.parent

    if not source_dist.is_dir():
        reasons.append("desktop_clean_room_source_dist_missing")
        return _result(
            now=now,
            source_dist=source_dist,
            clean_dir=clean_dir,
            clean_parent=clean_parent_path,
            copy_created=False,
            outside_repo=False,
            exit_code=127,
            timed_out=False,
            verification={},
            mutation_detected=False,
            reasons=reasons,
            evidence=evidence,
            removed=False,
        )
    if clean_dir.exists():
        shutil.rmtree(clean_dir)
    clean_dir.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source_dist, clean_dir, ignore=_copy_ignore)
    copy_created = True
    before = _artifact_signature(clean_dir)

    completed = _run_verify_cmd(
        clean_dir,
        timeout_seconds=timeout_seconds,
    )
    verification_payload = _extract_json(completed.stdout)
    verification = _mapping(verification_payload.get("desktop_distribution_verification"))
    forbidden_completed = _run_forbidden_path_verify(
        clean_dir,
        forbidden_path_markers=forbidden_markers,
        timeout_seconds=timeout_seconds,
    )
    forbidden_payload = _extract_json(forbidden_completed.stdout)
    forbidden_verification = _mapping(forbidden_payload.get("desktop_distribution_verification"))
    after = _artifact_signature(clean_dir)
    mutation_detected = before != after
    if mutation_detected:
        reasons.append("desktop_clean_room_artifact_mutated")
    reasons.extend(str(item) for item in verification.get("reasons", []) if item)
    evidence.extend(str(item) for item in verification.get("evidence", []) if item)
    if completed.returncode != 0:
        reasons.append("desktop_clean_room_verify_cmd_failed")
    if completed.timed_out:
        reasons.append("desktop_clean_room_verify_cmd_timeout")
    if forbidden_completed.returncode != 0:
        reasons.append("desktop_clean_room_forbidden_path_verify_failed")
        reasons.extend(str(item) for item in forbidden_verification.get("reasons", []) if item)
    if forbidden_completed.timed_out:
        reasons.append("desktop_clean_room_forbidden_path_verify_timeout")

    clean_resolved = clean_dir.resolve()
    outside_repo = _outside(clean_resolved, repo)
    if not outside_repo:
        reasons.append("desktop_clean_room_inside_repo")
    runtime_import_from_clean_room = _evidence_paths_inside(
        evidence,
        prefix="nova_auth_import:",
        root=clean_resolved,
    )
    slm_manifest_from_clean_room = _evidence_paths_inside(
        evidence,
        prefix="embedded_slm_manifest:",
        root=clean_resolved,
    )
    if not runtime_import_from_clean_room:
        reasons.append("desktop_clean_room_runtime_import_not_from_copy")
    if not slm_manifest_from_clean_room:
        reasons.append("desktop_clean_room_slm_manifest_not_from_copy")

    clean_room_smoke_passed = verification.get("smoke_passed") is True
    passed = (
        copy_created
        and outside_repo
        and completed.returncode == 0
        and not completed.timed_out
        and forbidden_completed.returncode == 0
        and not forbidden_completed.timed_out
        and verification.get("passed") is True
        and forbidden_verification.get("passed") is True
        and verification.get("checksums_verified") is True
        and verification.get("manifest_verified") is True
        and verification.get("no_repo_path_dependency") is True
        and verification.get("runtime_import_verified") is True
        and verification.get("embedded_slm_assets_verified") is True
        and clean_room_smoke_passed
        and verification.get("production_ready") is False
        and verification.get("desktop_release_ready") is False
        and runtime_import_from_clean_room
        and slm_manifest_from_clean_room
        and not mutation_detected
    )
    if passed:
        reasons.append("desktop_clean_room_smoke_verified")
    result = _result(
        now=now,
        source_dist=source_dist,
        clean_dir=clean_dir,
        clean_parent=clean_parent_path,
        copy_created=copy_created,
        outside_repo=outside_repo,
        exit_code=completed.returncode,
        timed_out=completed.timed_out,
        forbidden_exit_code=forbidden_completed.returncode,
        forbidden_timed_out=forbidden_completed.timed_out,
        forbidden_verification=forbidden_verification,
        verification=verification,
        mutation_detected=mutation_detected,
        reasons=reasons,
        evidence=evidence,
        removed=False,
        passed=passed,
        runtime_import_from_clean_room=runtime_import_from_clean_room,
        slm_manifest_from_clean_room=slm_manifest_from_clean_room,
    )
    if copy_created and not keep_artifacts and clean_dir.exists():
        shutil.rmtree(clean_dir, ignore_errors=True)
        result = replace(result, clean_room_removed=True)
    return result


@dataclass(frozen=True)
class _CommandResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def _run_verify_cmd(
    clean_dir: Path,
    *,
    timeout_seconds: int,
) -> _CommandResult:
    env = _clean_env(clean_dir)
    command = ["cmd.exe", "/d", "/c", "call ./verify.cmd --run-smoke"]
    try:
        completed = subprocess.run(
            command,
            cwd=clean_dir,
            env=env,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        return _CommandResult(
            returncode=124,
            stdout=exc.stdout or "",
            stderr=exc.stderr or str(exc),
            timed_out=True,
        )
    except OSError as exc:
        return _CommandResult(returncode=127, stdout="", stderr=str(exc))
    return _CommandResult(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def _run_forbidden_path_verify(
    clean_dir: Path,
    *,
    forbidden_path_markers: tuple[str, ...],
    timeout_seconds: int,
) -> _CommandResult:
    if not forbidden_path_markers:
        return _CommandResult(returncode=0, stdout='{"desktop_distribution_verification":{"passed":true}}', stderr="")
    env = _clean_env(clean_dir)
    command = [
        sys.executable,
        "scripts/verify_desktop_distribution.py",
        "--dist",
        str(clean_dir),
    ]
    for marker in forbidden_path_markers:
        if marker:
            command.extend(("--forbidden-path", marker))
    try:
        completed = subprocess.run(
            command,
            cwd=clean_dir,
            env=env,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        return _CommandResult(
            returncode=124,
            stdout=exc.stdout or "",
            stderr=exc.stderr or str(exc),
            timed_out=True,
        )
    except OSError as exc:
        return _CommandResult(returncode=127, stdout="", stderr=str(exc))
    return _CommandResult(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def _clean_env(clean_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    for key in ENV_KEYS_TO_CLEAR_FOR_SMOKE:
        env.pop(key, None)
    env["PYTHONPATH"] = str(clean_dir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    # Force UTF-8 so child Python processes emit non-ASCII paths (clean room dirs include
    # a space and a non-ASCII char by design) consistently; the readers decode utf-8.
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _result(  # noqa: PLR0913
    *,
    now: datetime,
    source_dist: Path,
    clean_dir: Path,
    clean_parent: Path,
    copy_created: bool,
    outside_repo: bool,
    exit_code: int,
    timed_out: bool,
    forbidden_exit_code: int = 0,
    forbidden_timed_out: bool = False,
    forbidden_verification: dict[str, Any] | None = None,
    verification: dict[str, Any],
    mutation_detected: bool,
    reasons: list[str],
    evidence: list[str],
    removed: bool,
    passed: bool = False,
    runtime_import_from_clean_room: bool = False,
    slm_manifest_from_clean_room: bool = False,
) -> DesktopCleanRoomSmokeResult:
    return DesktopCleanRoomSmokeResult(
        passed=passed,
        proof_level="active" if passed else "active_failed",
        checked_at=now,
        source_dist_dir=str(source_dist),
        clean_room_dir=str(clean_dir),
        clean_room_parent=str(clean_parent),
        clean_room_copy_created=copy_created,
        clean_room_root_outside_repo=outside_repo,
        verify_cmd_exit_code=exit_code,
        verify_cmd_timed_out=timed_out,
        clean_room_smoke_passed=verification.get("smoke_passed") is True,
        runtime_import_from_clean_room=runtime_import_from_clean_room,
        slm_manifest_from_clean_room=slm_manifest_from_clean_room,
        checksums_verified=verification.get("checksums_verified") is True,
        manifest_verified=verification.get("manifest_verified") is True,
        no_repo_path_dependency=verification.get("no_repo_path_dependency") is True,
        embedded_slm_assets_verified=verification.get("embedded_slm_assets_verified") is True,
        artifact_file_count=int(verification.get("file_count") or 0),
        artifact_mutation_detected=mutation_detected,
        forbidden_path_verified=(
            forbidden_exit_code == 0
            and not forbidden_timed_out
            and _mapping(forbidden_verification).get("passed") is True
        ),
        forbidden_path_verify_exit_code=forbidden_exit_code,
        external_pc_verified=False,
        production_ready=False,
        desktop_release_ready=False,
        production_status="blocked",
        reasons=tuple(dict.fromkeys(reasons)),
        evidence=tuple(dict.fromkeys(evidence)),
        clean_room_removed=removed,
    )


def _artifact_signature(root: Path) -> dict[str, tuple[int, str]]:
    return {
        path.relative_to(root).as_posix(): (path.stat().st_size, _sha256_file(path))
        for path in sorted(item for item in root.rglob("*") if item.is_file())
    }


def _clean_room_dir(clean_parent: str | Path | None) -> Path:
    if clean_parent is None:
        parent = Path(tempfile.mkdtemp(prefix="nova-auth-clean-room-parent-"))
    else:
        parent = Path(clean_parent).resolve()
    return parent / "NOVA AUTH clean ñ" / "nova-auth-desktop"


def _copy_ignore(_directory: str, names: list[str]) -> set[str]:
    return {name for name in names if name == "__pycache__" or name.endswith((".pyc", ".pyo"))}


def _evidence_paths_inside(evidence: list[str], *, prefix: str, root: Path) -> bool:
    matches = [item.removeprefix(prefix) for item in evidence if item.startswith(prefix)]
    if not matches:
        return False
    for raw_path in matches:
        path = Path(raw_path).resolve()
        if not _inside(path, root):
            return False
    return True


def _inside(path: Path, root: Path) -> bool:
    try:
        return path.is_relative_to(root)
    except OSError:
        return False


def _outside(path: Path, root: Path) -> bool:
    return not _inside(path, root)


def _extract_json(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if not stripped:
        return {}
    try:
        value = json.loads(stripped)
    except json.JSONDecodeError:
        value = None
    if isinstance(value, dict):
        return value
    decoder = json.JSONDecoder()
    for index, char in enumerate(stripped):
        if char != "{":
            continue
        try:
            value, _end = decoder.raw_decode(stripped[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return {}


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("desktop clean-room timestamp must be timezone-aware")
    return value.astimezone(UTC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run NOVA-AUTH desktop clean-room smoke.")
    parser.add_argument("--dist", default=str(Path("dist") / "nova-auth-desktop"))
    parser.add_argument("--clean-parent", default=None)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--keep-artifacts", action="store_true")
    parser.add_argument("--timeout-seconds", type=int, default=240)
    parser.add_argument("--forbidden-path", action="append", default=[])
    args = parser.parse_args(argv)
    result = run_desktop_clean_room_smoke(
        source_dist_dir=args.dist,
        clean_parent=args.clean_parent,
        repo_root=args.repo_root,
        keep_artifacts=args.keep_artifacts,
        timeout_seconds=args.timeout_seconds,
        forbidden_path_markers=tuple(args.forbidden_path) or None,
    )
    print(json.dumps({"desktop_clean_room_smoke": result.to_dict()}, sort_keys=True))
    return 0 if result.passed else 2
