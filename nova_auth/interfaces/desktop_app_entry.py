from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

APP_NAME = "NOVA-AUTH Desktop"
APP_VERSION = "0.39.0-desktop-smb"


def is_frozen() -> bool:
    """True when running from a PyInstaller bundle (sys.frozen / _MEIPASS set)."""

    return bool(getattr(sys, "frozen", False)) and hasattr(sys, "_MEIPASS")


def bundle_root() -> Path:
    """Return the directory holding bundled resources (frozen) or the repo root (source)."""

    if is_frozen():
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parents[2]


def _default_preflight_data_dir() -> str:
    import tempfile

    from nova_auth.interfaces.runtime_paths import default_app_data_dir

    try:
        return str(default_app_data_dir())
    except Exception:
        return str(Path(tempfile.gettempdir()) / "NOVA-AUTH-preflight")


def runtime_report() -> dict[str, object]:
    root = bundle_root()
    return {
        "app_name": APP_NAME,
        "app_version": APP_VERSION,
        "frozen": is_frozen(),
        "executable": sys.executable,
        "bundle_root": str(root),
        "policies_present": (root / "policies" / "nova_auth.rego").is_file(),
        "golden_corpus_present": (
            root / "policies" / "golden" / "mvp_policy_golden_corpus.json"
        ).is_file(),
        "opa_binary_present": (root / "tools" / "opa" / "opa.exe").is_file(),
        "production_ready": False,
        "desktop_smb_ready": False,
        "enterprise_production_ready": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nova-auth-desktop", description=APP_NAME)
    parser.add_argument("--version", action="store_true", help="Print version and exit.")
    parser.add_argument("--smoke", action="store_true", help="Print runtime report and exit.")
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="Run local Desktop/SMB self-checks against bundled resources and exit.",
    )
    parser.add_argument("--proof-out", default="", help="Write the --preflight proof JSON here.")
    parser.add_argument("--data-dir", default=None, help="Desktop runtime data directory.")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host.")
    parser.add_argument("--port", default="8765", help="Local API port.")
    args = parser.parse_args(argv)

    if args.version:
        print(f"{APP_NAME} {APP_VERSION}")
        return 0
    if args.smoke:
        print(json.dumps(runtime_report(), indent=2, sort_keys=True))
        return 0
    if args.preflight:
        from nova_auth.interfaces.desktop_self_check import (
            run_desktop_self_check,
            write_self_check_proof,
        )

        data_dir = args.data_dir or _default_preflight_data_dir()
        report = run_desktop_self_check(data_dir=data_dir, bundle_root=bundle_root())
        print(json.dumps(report, indent=2, sort_keys=True))
        if args.proof_out:
            write_self_check_proof(report, args.proof_out)
        return 0 if report["passed"] else 2

    # Frozen bundles ship their resources next to the executable; point the runtime there
    # so it never imports from or depends on a source checkout.
    root = bundle_root()
    if is_frozen():
        os.chdir(root)
    os.environ.setdefault("NOVA_AUTH_RUNTIME_MODE", "desktop_local")

    from nova_auth.interfaces.desktop_launcher import main as launcher_main

    return launcher_main(["--host", args.host, "--port", args.port, *(
        ["--data-dir", args.data_dir] if args.data_dir else []
    )])


if __name__ == "__main__":
    raise SystemExit(main())
