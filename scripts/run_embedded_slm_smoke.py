from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from nova_auth.adapters.ai.embedded_slm import (
    DEFAULT_EMBEDDED_SLM_MAX_TOKENS,
    DEFAULT_EMBEDDED_SLM_PROMPT,
    DEFAULT_EMBEDDED_SLM_TIMEOUT_SECONDS,
    run_embedded_slm_smoke,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run an active offline smoke test for the embedded proposal-only SLM.",
    )
    parser.add_argument("--manifest", default="models/slm/manifest.json")
    parser.add_argument("--prompt", default=DEFAULT_EMBEDDED_SLM_PROMPT)
    parser.add_argument("--timeout-seconds", type=float, default=DEFAULT_EMBEDDED_SLM_TIMEOUT_SECONDS)
    parser.add_argument("--max-tokens", type=int, default=DEFAULT_EMBEDDED_SLM_MAX_TOKENS)
    args = parser.parse_args(argv)

    result = run_embedded_slm_smoke(
        Path(args.manifest),
        prompt=args.prompt,
        timeout_seconds=args.timeout_seconds,
        max_tokens=args.max_tokens,
    )
    print(json.dumps({"embedded_slm_smoke": result.to_dict()}, indent=2, sort_keys=True))
    return 0 if result.passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
