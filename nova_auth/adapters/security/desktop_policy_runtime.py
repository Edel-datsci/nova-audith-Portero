from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nova_auth.adapters.policy_opa import client as policy_opa_client
from nova_auth.adapters.policy_opa.client import InProcessOpaPolicyEngineAdapter
from nova_auth.adapters.security.desktop_policy_bundle import (
    DEFAULT_OPA_PIN_PATH,
    DESKTOP_POLICY_BUNDLE_MANIFEST,
    GOLDEN_CORPUS_RELATIVE,
    run_desktop_policy_bundle_preflight,
)

OPA_EXE_ENV = "NOVA_AUTH_DESKTOP_OPA_EXE"
RUNTIME_MODE_BUNDLED_OPA = "bundled_opa"
RUNTIME_MODE_IN_PROCESS_FALLBACK = "in_process_fallback"
RUNTIME_MODE_UNAVAILABLE = "unavailable"
FALLBACK_SCOPE_GOLDEN_CORPUS = "mvp_golden_corpus_only"
MIN_GOLDEN_CORPUS_CASES = 8

# The OPA/policy runtime hardening amendment requires these behaviors in the corpus.
# Every deny/degrade/approval branch of the policy chain must be represented so the
# OPA<->in-process equivalence claim covers the full decision surface, not a sample.
REQUIRED_CORPUS_REASONS = frozenset(
    {
        "tier_sufficient",
        "a4_requires_l3_minimum",
        "warrant_tier_lower_than_required",
        "no_warrant",
        "expired_warrant",
        "revoked_warrant",
        "invalid_signature",
        "issuer_not_authorized_for_tier",
        "synthetic_evidence_not_allowed_in_prod",
        "unknown_action_type",
        "outside_mvp_action_type_default_deny",
        "unknown_action_class",
        "write_without_pep_default_deny",
        "action_type_not_in_warrant_scope",
        "action_class_not_allowed_by_warrant",
        "action_scope_not_subset_of_warrant_scope",
        "action_parameters_exceed_caps",
        "cap_splitting_detected",
        "degrade_a3_to_recommendation",
        "a2_l1_requires_human_approval",
        "a5_requires_independent_human_approval",
    }
)
_PROJECT_ROOT = Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class DesktopPolicyRuntimePreflightResult:
    passed: bool
    proof_level: str
    checked_at: datetime
    bundle_dir: str
    runtime_mode: str
    policy_bundle_id: str
    policy_commit_sha: str
    opa_binary_path: str
    opa_binary_sha256: str
    opa_binary_pinned: bool
    opa_version: str
    opa_test_executed: bool
    opa_test_passed: bool
    opa_test_case_count: int
    golden_corpus_path: str
    golden_corpus_sha256: str
    golden_corpus_case_count: int
    in_process_adapter_sha256: str
    in_process_corpus_passed: bool
    opa_equivalence_actively_verified: bool
    opa_policy_tests_verified: bool
    fallback_scope: str
    desktop_smb_policy_runtime_candidate: bool
    production_ready: bool
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "proof_level": self.proof_level,
            "checked_at": self.checked_at.isoformat(),
            "bundle_dir": self.bundle_dir,
            "runtime_mode": self.runtime_mode,
            "policy_bundle_id": self.policy_bundle_id,
            "policy_commit_sha": self.policy_commit_sha,
            "opa_binary_path": self.opa_binary_path,
            "opa_binary_sha256": self.opa_binary_sha256,
            "opa_binary_pinned": self.opa_binary_pinned,
            "opa_version": self.opa_version,
            "opa_test_executed": self.opa_test_executed,
            "opa_test_passed": self.opa_test_passed,
            "opa_test_case_count": self.opa_test_case_count,
            "golden_corpus_path": self.golden_corpus_path,
            "golden_corpus_sha256": self.golden_corpus_sha256,
            "golden_corpus_case_count": self.golden_corpus_case_count,
            "in_process_adapter_sha256": self.in_process_adapter_sha256,
            "in_process_corpus_passed": self.in_process_corpus_passed,
            "opa_equivalence_actively_verified": self.opa_equivalence_actively_verified,
            "opa_policy_tests_verified": self.opa_policy_tests_verified,
            "fallback_scope": self.fallback_scope,
            "desktop_smb_policy_runtime_candidate": self.desktop_smb_policy_runtime_candidate,
            "production_ready": self.production_ready,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
        }


@dataclass
class _RuntimeProbe:
    reasons: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    opa_binary_path: str = ""
    opa_binary_sha256: str = ""
    opa_binary_pinned: bool = False
    opa_version: str = ""
    opa_test_executed: bool = False
    opa_test_passed: bool = False
    opa_test_case_count: int = 0
    opa_equivalence_actively_verified: bool = False


def load_golden_corpus(corpus_path: str | Path) -> dict[str, Any]:
    """Load and structurally validate the MVP golden corpus, failing closed."""

    path = Path(corpus_path)
    if not path.is_file():
        raise RuntimeError("golden_corpus_missing")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("golden_corpus_invalid_json") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != "1.0":
        raise RuntimeError("golden_corpus_schema_invalid")
    cases = payload.get("cases")
    if not isinstance(cases, list) or len(cases) < MIN_GOLDEN_CORPUS_CASES:
        raise RuntimeError("golden_corpus_empty_or_too_small")
    seen_ids: set[str] = set()
    covered_reasons: set[str] = set()
    for case in cases:
        if not isinstance(case, dict):
            raise RuntimeError("golden_corpus_case_invalid")
        case_id = str(case.get("case_id", ""))
        expected = case.get("expected")
        case_input = case.get("input")
        if not case_id or not isinstance(expected, dict) or not isinstance(case_input, dict):
            raise RuntimeError("golden_corpus_case_invalid")
        if case_id in seen_ids:
            raise RuntimeError("golden_corpus_duplicate_case_id")
        seen_ids.add(case_id)
        decision = expected.get("decision")
        if decision not in {"ALLOW", "DENY", "DEGRADE", "PROBE", "HUMAN_APPROVAL"}:
            raise RuntimeError("golden_corpus_expected_decision_invalid")
        reason = expected.get("must_include_reason")
        if not isinstance(reason, str) or not reason:
            raise RuntimeError("golden_corpus_expected_reason_missing")
        covered_reasons.add(reason)
    missing = REQUIRED_CORPUS_REASONS - covered_reasons
    if missing:
        raise RuntimeError(
            "golden_corpus_missing_required_cases:" + ",".join(sorted(missing))
        )
    return payload


def evaluate_corpus_case(engine_result: dict[str, Any], expected: dict[str, Any]) -> list[str]:
    """Return mismatch reasons for one corpus case (empty list means match)."""

    mismatches: list[str] = []
    if str(engine_result.get("decision", "")) != str(expected.get("decision", "")):
        mismatches.append(
            f"decision_mismatch:expected={expected.get('decision')}:actual={engine_result.get('decision')}"
        )
    reasons = engine_result.get("reasons")
    reason_list = [str(item) for item in reasons] if isinstance(reasons, list) else []
    must_reason = str(expected.get("must_include_reason", ""))
    if must_reason and must_reason not in reason_list:
        mismatches.append(f"required_reason_missing:{must_reason}")
    must_obligation = expected.get("must_include_obligation")
    if isinstance(must_obligation, str) and must_obligation:
        obligations = engine_result.get("obligations")
        obligation_list = (
            [str(item) for item in obligations] if isinstance(obligations, list) else []
        )
        if must_obligation not in obligation_list:
            mismatches.append(f"required_obligation_missing:{must_obligation}")
    return mismatches


def run_in_process_golden_corpus(
    corpus: dict[str, Any],
    *,
    policy_bundle_id: str = "desktop_local_policy_runtime",
    policy_commit_sha: str = "desktop_local_policy_runtime",
) -> list[str]:
    """Evaluate every corpus case with the in-process adapter; return failures."""

    engine = InProcessOpaPolicyEngineAdapter(
        policy_bundle_id=policy_bundle_id,
        policy_commit_sha=policy_commit_sha,
    )
    failures: list[str] = []
    for case in corpus["cases"]:
        result = engine.decide(case["input"])
        for mismatch in evaluate_corpus_case(result, case["expected"]):
            failures.append(f"in_process:{case['case_id']}:{mismatch}")
    return failures


def in_process_adapter_sha256() -> str:
    # When frozen (PyInstaller), the adapter source lives inside the PYZ archive, not on
    # disk, so it cannot be hashed individually; the artifact manifest already binds the
    # whole executable. Report a stable frozen marker instead of failing.
    source = Path(policy_opa_client.__file__)
    if not source.is_file():
        return "frozen:in_process_adapter_integrity_via_artifact_manifest"
    return _sha256_file(source)


def resolve_pinned_opa_binary(
    *,
    opa_exe_path: str | Path | None = None,
    opa_pin_path: str | Path | None = None,
    manifest_opa_pin: dict[str, Any] | None = None,
) -> tuple[Path | None, dict[str, Any] | None, list[str]]:
    """Resolve the OPA binary and its trust pin.

    Returns (binary_path_or_none, pin_or_none, hard_failure_reasons). A present binary whose
    hash mismatches the pin is a hard failure (possible tampering); a missing binary is not.
    """

    reasons: list[str] = []
    pin = _load_pin_file(opa_pin_path)
    if pin is not None and manifest_opa_pin:
        manifest_sha = str(manifest_opa_pin.get("sha256", "")).lower()
        if manifest_sha and manifest_sha != pin["sha256"]:
            return None, None, ["opa_pin_conflict_between_manifest_and_pin_file"]
    if pin is None and manifest_opa_pin:
        manifest_sha = str(manifest_opa_pin.get("sha256", "")).lower()
        if len(manifest_sha) == 64:
            pin = {key: manifest_opa_pin.get(key, "") for key in ("version", "license")}
            pin["sha256"] = manifest_sha

    candidates: list[Path] = []
    if opa_exe_path:
        candidates.append(Path(opa_exe_path))
    env_path = os.getenv(OPA_EXE_ENV, "").strip()
    if env_path:
        candidates.append(Path(env_path))
    candidates.append(_PROJECT_ROOT / "tools" / "opa" / "opa.exe")

    for candidate in candidates:
        if not candidate.is_file():
            continue
        if pin is None:
            reasons.append("opa_binary_present_but_unpinned_ignored")
            return None, None, []
        observed = _sha256_file(candidate).removeprefix("sha256:")
        if observed != pin["sha256"]:
            return (
                None,
                None,
                [f"opa_binary_hash_mismatch_fail_closed:{candidate.name}"],
            )
        return candidate, pin, []
    return None, pin, []


def run_desktop_policy_runtime_preflight(  # noqa: PLR0912, PLR0915
    bundle_dir: str | Path,
    *,
    opa_exe_path: str | Path | None = None,
    opa_pin_path: str | Path | None = None,
    checked_at: datetime | None = None,
    timeout_seconds: int = 120,
) -> DesktopPolicyRuntimePreflightResult:
    """Active preflight for the desktop local policy runtime.

    Trust order, fail closed:
    1. Bundle integrity (hash manifest) must pass.
    2. The golden corpus must be present, hash-pinned by the bundle manifest, structurally
       valid, non-empty, and cover the mandatory amendment cases.
    3. The in-process adapter must reproduce every expected corpus outcome.
    4. If a pinned `opa.exe` is available: `opa test` (JSON output, non-empty, all passed)
       plus per-case OPA<->in-process equivalence are required. A binary that mismatches the
       pin is a hard failure, never a silent fallback.
    5. Without an OPA binary the runtime passes only as an explicitly scoped in-process
       fallback; it never claims `opa_policy_tests_verified` and never claims SMB candidacy.

    Environment self-attestation (e.g. NOVA_AUTH_OPA_POLICY_TESTS_PASSED) is never read.
    """

    now = _utc(checked_at)
    root = Path(bundle_dir)
    probe = _RuntimeProbe()

    bundle = run_desktop_policy_bundle_preflight(root, checked_at=now)
    if not bundle.passed:
        return _failed(
            now=now,
            root=root,
            probe=probe,
            policy_bundle_id=bundle.policy_bundle_id,
            policy_commit_sha=bundle.policy_commit_sha,
            reasons=("desktop_policy_bundle_integrity_failed", *bundle.reasons),
        )
    probe.evidence.extend(bundle.evidence)

    corpus_path = root / GOLDEN_CORPUS_RELATIVE
    try:
        corpus = load_golden_corpus(corpus_path)
    except RuntimeError as exc:
        return _failed(
            now=now,
            root=root,
            probe=probe,
            policy_bundle_id=bundle.policy_bundle_id,
            policy_commit_sha=bundle.policy_commit_sha,
            reasons=(str(exc),),
        )
    golden_corpus_sha256 = _sha256_file(corpus_path)
    golden_corpus_case_count = len(corpus["cases"])

    corpus_failures = run_in_process_golden_corpus(
        corpus,
        policy_bundle_id=bundle.policy_bundle_id,
        policy_commit_sha=bundle.policy_commit_sha,
    )
    in_process_corpus_passed = not corpus_failures
    if corpus_failures:
        return _failed(
            now=now,
            root=root,
            probe=probe,
            policy_bundle_id=bundle.policy_bundle_id,
            policy_commit_sha=bundle.policy_commit_sha,
            golden_corpus_sha256=golden_corpus_sha256,
            golden_corpus_case_count=golden_corpus_case_count,
            reasons=("in_process_golden_corpus_failed", *corpus_failures[:10]),
        )

    manifest = _read_json(root / DESKTOP_POLICY_BUNDLE_MANIFEST)
    manifest_pin = manifest.get("opa_pin") if isinstance(manifest.get("opa_pin"), dict) else None
    binary, pin, hard_failures = resolve_pinned_opa_binary(
        opa_exe_path=opa_exe_path,
        opa_pin_path=opa_pin_path,
        manifest_opa_pin=manifest_pin,
    )
    if hard_failures:
        return _failed(
            now=now,
            root=root,
            probe=probe,
            policy_bundle_id=bundle.policy_bundle_id,
            policy_commit_sha=bundle.policy_commit_sha,
            golden_corpus_sha256=golden_corpus_sha256,
            golden_corpus_case_count=golden_corpus_case_count,
            in_process_corpus_passed=True,
            reasons=tuple(hard_failures),
        )

    if binary is not None and pin is not None:
        probe.opa_binary_path = str(binary)
        probe.opa_binary_sha256 = "sha256:" + pin["sha256"]
        probe.opa_binary_pinned = True
        _run_opa_checks(
            probe=probe,
            binary=binary,
            bundle_dir=root,
            corpus=corpus,
            bundle_id=bundle.policy_bundle_id,
            commit_sha=bundle.policy_commit_sha,
            timeout_seconds=timeout_seconds,
        )
        opa_ok = (
            probe.opa_test_executed
            and probe.opa_test_passed
            and probe.opa_test_case_count > 0
            and probe.opa_equivalence_actively_verified
        )
        if not opa_ok:
            return _failed(
                now=now,
                root=root,
                probe=probe,
                policy_bundle_id=bundle.policy_bundle_id,
                policy_commit_sha=bundle.policy_commit_sha,
                golden_corpus_sha256=golden_corpus_sha256,
                golden_corpus_case_count=golden_corpus_case_count,
                in_process_corpus_passed=True,
                reasons=("opa_active_verification_failed", *probe.reasons[:10]),
            )
        return DesktopPolicyRuntimePreflightResult(
            passed=True,
            proof_level="active",
            checked_at=now,
            bundle_dir=str(root),
            runtime_mode=RUNTIME_MODE_BUNDLED_OPA,
            policy_bundle_id=bundle.policy_bundle_id,
            policy_commit_sha=bundle.policy_commit_sha,
            opa_binary_path=probe.opa_binary_path,
            opa_binary_sha256=probe.opa_binary_sha256,
            opa_binary_pinned=True,
            opa_version=probe.opa_version,
            opa_test_executed=True,
            opa_test_passed=True,
            opa_test_case_count=probe.opa_test_case_count,
            golden_corpus_path=str(corpus_path),
            golden_corpus_sha256=golden_corpus_sha256,
            golden_corpus_case_count=golden_corpus_case_count,
            in_process_adapter_sha256=in_process_adapter_sha256(),
            in_process_corpus_passed=True,
            opa_equivalence_actively_verified=True,
            opa_policy_tests_verified=True,
            fallback_scope="",
            desktop_smb_policy_runtime_candidate=True,
            production_ready=False,
            reasons=(
                "desktop_policy_runtime_bundled_opa_verified",
                "opa_policy_tests_active_verified",
                "opa_in_process_equivalence_verified",
                "production_ready_requires_enterprise_proofs",
                *probe.reasons,
            ),
            evidence=tuple(probe.evidence),
        )

    return DesktopPolicyRuntimePreflightResult(
        passed=True,
        proof_level="active",
        checked_at=now,
        bundle_dir=str(root),
        runtime_mode=RUNTIME_MODE_IN_PROCESS_FALLBACK,
        policy_bundle_id=bundle.policy_bundle_id,
        policy_commit_sha=bundle.policy_commit_sha,
        opa_binary_path="",
        opa_binary_sha256="",
        opa_binary_pinned=False,
        opa_version="",
        opa_test_executed=False,
        opa_test_passed=False,
        opa_test_case_count=0,
        golden_corpus_path=str(corpus_path),
        golden_corpus_sha256=golden_corpus_sha256,
        golden_corpus_case_count=golden_corpus_case_count,
        in_process_adapter_sha256=in_process_adapter_sha256(),
        in_process_corpus_passed=True,
        opa_equivalence_actively_verified=False,
        opa_policy_tests_verified=False,
        fallback_scope=FALLBACK_SCOPE_GOLDEN_CORPUS,
        desktop_smb_policy_runtime_candidate=False,
        production_ready=False,
        reasons=(
            "opa_runtime_unavailable_in_process_fallback_scoped",
            "in_process_golden_corpus_verified",
            "opa_policy_tests_not_verified",
            "fallback_not_sufficient_for_desktop_smb_gate",
            *probe.reasons,
        ),
        evidence=tuple(probe.evidence),
    )


def _run_opa_checks(  # noqa: PLR0913
    *,
    probe: _RuntimeProbe,
    binary: Path,
    bundle_dir: Path,
    corpus: dict[str, Any],
    bundle_id: str,
    commit_sha: str,
    timeout_seconds: int,
) -> None:
    version = _run_command([str(binary), "version"], timeout_seconds)
    if version is None:
        probe.reasons.append("opa_version_command_failed")
        return
    probe.opa_version = next(
        (
            line.split(":", 1)[1].strip()
            for line in version.stdout.splitlines()
            if line.lower().startswith("version:")
        ),
        "",
    )

    test_run = _run_command(
        [str(binary), "test", str(bundle_dir), "-f", "json"],
        timeout_seconds,
    )
    if test_run is None:
        probe.reasons.append("opa_test_execution_failed")
        return
    probe.opa_test_executed = True
    try:
        results = json.loads(test_run.stdout or "[]")
    except json.JSONDecodeError:
        probe.reasons.append("opa_test_output_not_json")
        return
    if not isinstance(results, list) or not results:
        # Mirrors the documented `--fail-on-empty` intent: an empty suite never passes.
        probe.reasons.append("opa_test_suite_empty_rejected")
        return
    probe.opa_test_case_count = len(results)
    failures = [item for item in results if isinstance(item, dict) and item.get("fail")]
    errors = [item for item in results if isinstance(item, dict) and item.get("error")]
    if failures or errors or test_run.returncode != 0:
        probe.reasons.append(f"opa_test_failures:{len(failures) + len(errors)}")
        return
    probe.opa_test_passed = True
    probe.evidence.append(f"opa_test_cases:{len(results)}")

    engine = InProcessOpaPolicyEngineAdapter(
        policy_bundle_id=bundle_id,
        policy_commit_sha=commit_sha,
    )
    policy_path = bundle_dir / "nova_auth.rego"
    equivalence_failures: list[str] = []
    for case in corpus["cases"]:
        eval_run = _run_command(
            [
                str(binary),
                "eval",
                "-d",
                str(policy_path),
                "--stdin-input",
                "-f",
                "json",
                "data.nova.authz.decision",
            ],
            timeout_seconds,
            stdin_text=json.dumps(case["input"]),
        )
        if eval_run is None or eval_run.returncode != 0:
            equivalence_failures.append(f"opa_eval_failed:{case['case_id']}")
            continue
        opa_value = _extract_eval_value(eval_run.stdout)
        if opa_value is None:
            equivalence_failures.append(f"opa_eval_result_missing:{case['case_id']}")
            continue
        expected = case["expected"]
        for mismatch in evaluate_corpus_case(opa_value, expected):
            equivalence_failures.append(f"opa:{case['case_id']}:{mismatch}")
        in_process_value = engine.decide(case["input"])
        if str(opa_value.get("decision", "")) != str(in_process_value.get("decision", "")):
            equivalence_failures.append(
                f"equivalence:{case['case_id']}:opa={opa_value.get('decision')}"
                f":in_process={in_process_value.get('decision')}"
            )
    if equivalence_failures:
        probe.reasons.extend(equivalence_failures[:10])
        return
    probe.opa_equivalence_actively_verified = True
    probe.evidence.append(f"opa_equivalence_cases:{len(corpus['cases'])}")


def _extract_eval_value(stdout: str) -> dict[str, Any] | None:
    try:
        payload = json.loads(stdout or "{}")
    except json.JSONDecodeError:
        return None
    results = payload.get("result")
    if not isinstance(results, list) or not results:
        return None
    expressions = results[0].get("expressions") if isinstance(results[0], dict) else None
    if not isinstance(expressions, list) or not expressions:
        return None
    value = expressions[0].get("value") if isinstance(expressions[0], dict) else None
    return value if isinstance(value, dict) else None


def _run_command(
    command: list[str],
    timeout_seconds: int,
    *,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_seconds,
            input=stdin_text,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _load_pin_file(opa_pin_path: str | Path | None) -> dict[str, Any] | None:
    path = Path(opa_pin_path) if opa_pin_path else _PROJECT_ROOT / DEFAULT_OPA_PIN_PATH
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    sha256 = str(payload.get("sha256", "")).lower()
    if len(sha256) != 64 or any(char not in "0123456789abcdef" for char in sha256):
        return None
    return {
        "sha256": sha256,
        "version": str(payload.get("version", "")),
        "license": str(payload.get("license", "")),
    }


def _failed(  # noqa: PLR0913
    *,
    now: datetime,
    root: Path,
    probe: _RuntimeProbe,
    policy_bundle_id: str,
    policy_commit_sha: str,
    reasons: tuple[str, ...],
    golden_corpus_sha256: str = "",
    golden_corpus_case_count: int = 0,
    in_process_corpus_passed: bool = False,
) -> DesktopPolicyRuntimePreflightResult:
    return DesktopPolicyRuntimePreflightResult(
        passed=False,
        proof_level="active_failed",
        checked_at=now,
        bundle_dir=str(root),
        runtime_mode=RUNTIME_MODE_UNAVAILABLE,
        policy_bundle_id=policy_bundle_id,
        policy_commit_sha=policy_commit_sha,
        opa_binary_path=probe.opa_binary_path,
        opa_binary_sha256=probe.opa_binary_sha256,
        opa_binary_pinned=probe.opa_binary_pinned,
        opa_version=probe.opa_version,
        opa_test_executed=probe.opa_test_executed,
        opa_test_passed=probe.opa_test_passed,
        opa_test_case_count=probe.opa_test_case_count,
        golden_corpus_path=str(root / GOLDEN_CORPUS_RELATIVE),
        golden_corpus_sha256=golden_corpus_sha256,
        golden_corpus_case_count=golden_corpus_case_count,
        in_process_adapter_sha256=in_process_adapter_sha256(),
        in_process_corpus_passed=in_process_corpus_passed,
        opa_equivalence_actively_verified=False,
        opa_policy_tests_verified=False,
        fallback_scope="",
        desktop_smb_policy_runtime_candidate=False,
        production_ready=False,
        reasons=reasons,
        evidence=tuple(probe.evidence),
    )


def _read_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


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
        raise ValueError("desktop policy runtime timestamp must be timezone-aware")
    return value.astimezone(UTC)
