from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from threading import RLock
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

PANEL_COOKIE_NAME = "nova_panel_session"
PANEL_PATH_PREFIX = "/panel"
BOOTSTRAP_TOKEN_TTL_SECONDS = 600
SESSION_TTL_SECONDS = 12 * 3600
# Loopback-only product (38F): the browser may only reach the panel through these hosts.
# Any other Host header is a DNS-rebinding attempt and fails closed.
ALLOWED_PANEL_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "[::1]", "::1"})


@dataclass
class PanelSessionManager:
    """Single-use bootstrap token -> short-lived session cookie for the local panel.

    The panel is a pure API client (AD-2 of the commercial surface plan): this manager
    never grants authority, it only gates read access to the loopback panel surface.
    Tokens and sessions are stored as SHA-256 hashes; the plaintext bootstrap token is
    wiped after first exchange.
    """

    _lock: RLock = field(default_factory=RLock, init=False)
    _bootstrap_plain: str | None = field(default=None, init=False)
    _bootstrap_hash: str = field(default="", init=False)
    _bootstrap_expires_at: datetime = field(
        default_factory=lambda: datetime.now(UTC), init=False
    )
    _bootstrap_used: bool = field(default=False, init=False)
    _sessions: dict[str, datetime] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.reset_bootstrap_token()

    def reset_bootstrap_token(self, *, now: datetime | None = None) -> str:
        """Generate a fresh single-use token; returns the plaintext exactly once."""

        with self._lock:
            token = secrets.token_urlsafe(32)
            self._bootstrap_plain = token
            self._bootstrap_hash = _sha256(token)
            self._bootstrap_expires_at = _utc(now) + timedelta(
                seconds=BOOTSTRAP_TOKEN_TTL_SECONDS
            )
            self._bootstrap_used = False
            return token

    def panel_url(self, *, host: str = "127.0.0.1", port: int = 8765) -> str:
        with self._lock:
            if self._bootstrap_plain is None or self._bootstrap_used:
                return f"http://{host}:{port}{PANEL_PATH_PREFIX}/"
            return f"http://{host}:{port}{PANEL_PATH_PREFIX}/#t={self._bootstrap_plain}"

    def exchange(self, token: str, *, now: datetime | None = None) -> str | None:
        """Exchange the bootstrap token for a session id; single use, fail closed."""

        current = _utc(now)
        with self._lock:
            if (
                not token
                or self._bootstrap_used
                or current > self._bootstrap_expires_at
                or not secrets.compare_digest(_sha256(token), self._bootstrap_hash)
            ):
                return None
            self._bootstrap_used = True
            self._bootstrap_plain = None
            session_id = secrets.token_urlsafe(32)
            self._sessions[_sha256(session_id)] = current + timedelta(
                seconds=SESSION_TTL_SECONDS
            )
            return session_id

    def validate(self, session_id: str | None, *, now: datetime | None = None) -> bool:
        if not session_id:
            return False
        current = _utc(now)
        with self._lock:
            expires_at = self._sessions.get(_sha256(session_id))
            if expires_at is None:
                return False
            if current > expires_at:
                self._sessions.pop(_sha256(session_id), None)
                return False
            return True

    def revoke_all(self) -> None:
        with self._lock:
            self._sessions.clear()


class PanelSecurityMiddleware:
    """Origin/Host enforcement plus session gating for every /panel path.

    Defenses (per the 38F local HTTP hardening amendment, now applied to the panel):
    - Host allowlist -> DNS-rebinding fails closed;
    - Origin allowlist on state-changing requests -> CSRF fails closed;
    - session cookie required for /panel/api/* -> an unauthenticated local process
      cannot read governance data through the browser surface.
    Static panel assets and the token-exchange endpoint are reachable without a
    session; everything they expose is the login screen itself.
    """

    def __init__(self, app: ASGIApp, *, session_manager: PanelSessionManager) -> None:
        self.app = app
        self.session_manager = session_manager

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].startswith(PANEL_PATH_PREFIX):
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive=receive)
        rejection = self._reject_reason(request)
        if rejection is not None:
            response = JSONResponse(
                {"detail": rejection}, status_code=403 if "origin" in rejection or "host" in rejection else 401
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)

    def _reject_reason(self, request: Request) -> str | None:
        host_header = request.headers.get("host", "")
        if _hostname(host_header) not in ALLOWED_PANEL_HOSTNAMES:
            return "panel_host_not_allowed"

        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            origin = request.headers.get("origin", "")
            if origin:
                parsed = urlsplit(origin)
                if parsed.scheme != "http" or parsed.hostname not in ALLOWED_PANEL_HOSTNAMES:
                    return "panel_origin_not_allowed"

        path = request.url.path
        if path.startswith(f"{PANEL_PATH_PREFIX}/api/"):
            session_id = request.cookies.get(PANEL_COOKIE_NAME)
            if not self.session_manager.validate(session_id):
                return "panel_session_required"
        return None


def _hostname(host_header: str) -> str:
    value = host_header.strip().lower()
    if not value:
        return ""
    if value.startswith("["):  # bracketed IPv6 with optional port
        return value.split("]", 1)[0] + "]"
    return value.rsplit(":", 1)[0] if ":" in value else value


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("panel security timestamp must be timezone-aware")
    return value.astimezone(UTC)
