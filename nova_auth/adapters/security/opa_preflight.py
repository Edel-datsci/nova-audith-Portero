from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class OpaPolicyTestResult:
    passed: bool
    active_infra_verified: bool
    blocked_by_missing_infra: bool
    runner: str | None
    command: tuple[str, ...]
    stdout: str
    stderr: str
    reasons: tuple[str, ...]


def run_opa_policy_tests(
    policies_dir: Path = Path("policies"),
    *,
    timeout_seconds: int = 30,
    allow_container: bool = True,
) -> OpaPolicyTestResult:
    """Run `opa test` with an actively rejected empty suite.

    OPA has no `--fail-on-empty` flag (the old invocation failed on every real OPA), so the
    suite is executed with JSON output and an empty result list is rejected here, fail closed.
    Resolution order: pinned repo-local binary (hash-verified), `opa` on PATH, then the pinned
    OPA container when Docker is available.
    """

    policy = policies_dir / "nova_auth.rego"
    tests = policies_dir / "nova_auth_test.rego"
    if not policy.exists() or not tests.exists():
        return OpaPolicyTestResult(
            passed=False,
            active_infra_verified=False,
            blocked_by_missing_infra=False,
            runner=None,
            command=(),
            stdout="",
            stderr="",
            reasons=("opa_policy_files_missing",),
        )

    pinned = _resolve_pinned_local_opa()
    if pinned is not None:
        return _run_json_test_command(
            (str(pinned), "test", str(policies_dir), "-f", "json"),
            "pinned_local_opa",
            timeout_seconds,
        )

    opa = shutil.which("opa")
    if opa is not None:
        return _run_json_test_command(
            (opa, "test", str(policies_dir), "-f", "json"),
            "local_opa",
            timeout_seconds,
        )

    docker = shutil.which("docker")
    if allow_container and docker is not None:
        policies_path = policies_dir.resolve()
        command = (
            docker,
            "run",
            "--rm",
            "-v",
            f"{policies_path.as_posix()}:/policies:ro",
            "openpolicyagent/opa:1.4.2",
            "test",
            "/policies",
            "-f",
            "json",
        )
        return _run_json_test_command(command, "container_opa", timeout_seconds)

    return OpaPolicyTestResult(
        passed=False,
        active_infra_verified=False,
        blocked_by_missing_infra=True,
        runner=None,
        command=(),
        stdout="",
        stderr="",
        reasons=("opa_runtime_unavailable",),
    )


def _resolve_pinned_local_opa() -> Path | None:
    """Return the repo-local opa.exe only when it matches the committed hash pin."""

    try:
        from nova_auth.adapters.security.desktop_policy_runtime import (
            resolve_pinned_opa_binary,
        )
    except ImportError:
        return None
    binary, _pin, hard_failures = resolve_pinned_opa_binary()
    if hard_failures or binary is None:
        return None
    return binary


def _run_json_test_command(
    command: tuple[str, ...],
    runner: str,
    timeout_seconds: int,
) -> OpaPolicyTestResult:
    try:
        completed = subprocess.run(
            list(command),
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_seconds,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return OpaPolicyTestResult(
            passed=False,
            active_infra_verified=False,
            blocked_by_missing_infra=False,
            runner=runner,
            command=command,
            stdout="",
            stderr=str(exc),
            reasons=("opa_policy_test_active_execution_failed", exc.__class__.__name__),
        )

    if runner == "container_opa" and _looks_like_container_infra_failure(completed.stderr):
        return OpaPolicyTestResult(
            passed=False,
            active_infra_verified=False,
            blocked_by_missing_infra=True,
            runner=runner,
            command=command,
            stdout=completed.stdout,
            stderr=completed.stderr,
            reasons=("opa_container_runtime_unavailable",),
        )

    try:
        results = json.loads(completed.stdout or "[]")
    except json.JSONDecodeError:
        return OpaPolicyTestResult(
            passed=False,
            active_infra_verified=True,
            blocked_by_missing_infra=False,
            runner=runner,
            command=command,
            stdout=completed.stdout,
            stderr=completed.stderr,
            reasons=("opa_policy_test_output_not_json",),
        )
    if not isinstance(results, list) or not results:
        return OpaPolicyTestResult(
            passed=False,
            active_infra_verified=True,
            blocked_by_missing_infra=False,
            runner=runner,
            command=command,
            stdout=completed.stdout,
            stderr=completed.stderr,
            reasons=("opa_policy_test_suite_empty_rejected",),
        )
    failed = [
        item
        for item in results
        if isinstance(item, dict) and (item.get("fail") or item.get("error"))
    ]
    if failed or completed.returncode != 0:
        return OpaPolicyTestResult(
            passed=False,
            active_infra_verified=True,
            blocked_by_missing_infra=False,
            runner=runner,
            command=command,
            stdout=completed.stdout,
            stderr=completed.stderr,
            reasons=("opa_policy_tests_failed",),
        )
    return OpaPolicyTestResult(
        passed=True,
        active_infra_verified=True,
        blocked_by_missing_infra=False,
        runner=runner,
        command=command,
        stdout=completed.stdout,
        stderr=completed.stderr,
        reasons=("opa_policy_tests_active_verified", f"opa_test_cases:{len(results)}"),
    )


def _looks_like_container_infra_failure(stderr: str) -> bool:
    lowered = stderr.lower()
    return any(
        token in lowered
        for token in (
            "cannot connect to the docker daemon",
            "error during connect",
            "is the docker daemon running",
            "unable to find image",
            "pull access denied",
            "no such host",
            "network is unreachable",
            "manifest unknown",
        )
    )
