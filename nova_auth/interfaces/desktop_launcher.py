from __future__ import annotations

import argparse
import os

import uvicorn

from nova_auth.interfaces.desktop_bootstrap import bootstrap_desktop_runtime


def build_launcher_environment(*, data_dir: str | None = None) -> dict[str, str]:
    result = bootstrap_desktop_runtime(data_dir=data_dir)
    return result.launcher_environment


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the NOVA-AUTH desktop local API.")
    parser.add_argument("--data-dir", default=None, help="Desktop runtime data directory.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for the local API.")
    parser.add_argument("--port", default="8765", help="Bind port for the local API.")
    args = parser.parse_args(argv)

    launcher_env = build_launcher_environment(data_dir=args.data_dir)
    for key, value in launcher_env.items():
        os.environ.setdefault(key, value)

    os.environ.setdefault("NOVA_AUTH_PANEL_PORT", str(args.port))
    uvicorn.run(
        "nova_auth.interfaces.http.main:app",
        host=args.host,
        port=int(args.port),
        log_level="info",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
