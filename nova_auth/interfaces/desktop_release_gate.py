from __future__ import annotations

import argparse
import json
from pathlib import Path

from nova_auth.application.desktop_release_service import DesktopReleaseService


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run NOVA-AUTH desktop release gate.")
    parser.add_argument("--project-root", default=".")
    parser.add_argument("--dist", default=str(Path("dist") / "nova-auth-desktop"))
    parser.add_argument("--evidence", default=str(Path("docs") / "upgrade_evidence" / "final"))
    parser.add_argument("--clean-parent", default=None)
    parser.add_argument("--timeout-seconds", type=int, default=240)
    parser.add_argument(
        "--evidence-only",
        action="store_true",
        help="Do not run active dist/clean-room checks; verify existing evidence only.",
    )
    parser.add_argument(
        "--no-self-section-required",
        action="store_true",
        help="Allow evaluating before the desktop_release_gate evidence section exists.",
    )
    args = parser.parse_args(argv)

    report = DesktopReleaseService().evaluate(
        project_root=args.project_root,
        dist_dir=args.dist,
        evidence_dir=args.evidence,
        clean_parent=args.clean_parent,
        timeout_seconds=args.timeout_seconds,
        run_active_checks=not args.evidence_only,
        run_clean_room=not args.evidence_only,
        require_self_section=not args.no_self_section_required,
    )
    print(
        json.dumps(
            {"desktop_release_gate": report.model_dump(mode="json")},
            sort_keys=True,
        )
    )
    return 0 if report.passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
