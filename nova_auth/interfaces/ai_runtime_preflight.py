from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime

from nova_auth.adapters.ai.preflight import run_ai_runtime_preflight


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run NOVA-AUTH AI runtime preflight.")
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=2.0,
        help="LLM endpoint timeout for proposal-only smoke.",
    )
    args = parser.parse_args(argv)
    try:
        result = run_ai_runtime_preflight(timeout_seconds=args.timeout_seconds)
        payload = result.to_dict()
        exit_code = 0 if result.passed else 2
    except RuntimeError as exc:
        payload = {
            "passed": False,
            "proof_level": "config_failed",
            "checked_at": datetime.now(UTC).isoformat(),
            "proposal_only": True,
            "active_infra_verified": False,
            "blocked_by_missing_infra": False,
            "production_ready": False,
            "reasons": ["ai_runtime_config_failed", str(exc)],
            "evidence": [],
        }
        exit_code = 2
    print(json.dumps({"ai_runtime_preflight": payload}, sort_keys=True))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

