from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "NOVA-AUTH"


@dataclass(frozen=True)
class RuntimePaths:
    data_dir: Path
    local_state_dir: Path
    sqlite_db_file: Path
    policy_bundle_dir: Path
    config_dir: Path
    config_file: Path
    logs_dir: Path
    proofs_dir: Path
    models_dir: Path
    keystore_dir: Path


def default_app_data_dir(*, app_name: str = APP_NAME) -> Path:
    """Return the OS app-data root without creating files or directories."""

    override = os.getenv("NOVA_AUTH_DESKTOP_DATA_DIR", "").strip()
    if override:
        return Path(override).expanduser()

    if os.name == "nt":
        base = os.getenv("LOCALAPPDATA") or os.getenv("APPDATA")
        if base:
            return Path(base).expanduser() / app_name

    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / app_name

    xdg_data_home = os.getenv("XDG_DATA_HOME", "").strip()
    base = Path(xdg_data_home).expanduser() if xdg_data_home else Path.home() / ".local" / "share"
    return base / "nova-auth"


def resolve_runtime_paths(*, runtime_mode: str, data_dir: str | None = None) -> RuntimePaths:
    """Resolve runtime paths for dev/desktop/production without side effects."""

    if data_dir:
        root = Path(data_dir).expanduser()
    elif runtime_mode == "desktop_local":
        root = default_app_data_dir()
    elif runtime_mode == "production":
        root = Path(os.getenv("NOVA_AUTH_PRODUCTION_DATA_DIR", "/var/lib/nova-auth")).expanduser()
    else:
        root = Path(os.getenv("NOVA_AUTH_DEV_DATA_DIR", ".nova_auth")).expanduser()

    local_state_dir = root / "data"
    config_dir = root / "config"
    return RuntimePaths(
        data_dir=root,
        local_state_dir=local_state_dir,
        sqlite_db_file=local_state_dir / "nova-auth.sqlite3",
        policy_bundle_dir=root / "policy_bundle",
        config_dir=config_dir,
        config_file=config_dir / "nova-auth.toml",
        logs_dir=root / "logs",
        proofs_dir=root / "proofs",
        models_dir=root / "models",
        keystore_dir=root / "keystore",
    )


def ensure_runtime_dirs(paths: RuntimePaths) -> None:
    """Create runtime directories deliberately; settings resolution never writes."""

    for path in (
        paths.data_dir,
        paths.local_state_dir,
        paths.policy_bundle_dir,
        paths.config_dir,
        paths.logs_dir,
        paths.proofs_dir,
        paths.models_dir,
        paths.keystore_dir,
    ):
        path.mkdir(parents=True, exist_ok=True)
