from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nova_auth.interfaces.desktop_distribution import verify_main

if __name__ == "__main__":
    raise SystemExit(verify_main())
