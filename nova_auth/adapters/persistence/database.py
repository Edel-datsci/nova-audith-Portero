from __future__ import annotations

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker


def build_engine(
    database_url: str,
    *,
    connect_timeout_seconds: int = 5,
    statement_timeout_ms: int = 5000,
) -> Engine:
    if not database_url.startswith(("postgresql://", "postgresql+psycopg://", "sqlite://")):
        raise RuntimeError("unsupported database URL for NOVA-AUTH SQLAlchemy persistence")
    normalized_url = database_url
    if database_url.startswith("postgresql://"):
        normalized_url = "postgresql+psycopg://" + database_url.removeprefix("postgresql://")
    connect_args: dict[str, object] = {}
    if normalized_url.startswith("postgresql+psycopg://"):
        connect_args = {
            "connect_timeout": connect_timeout_seconds,
            "options": f"-c statement_timeout={statement_timeout_ms}",
        }
    sqlite = normalized_url.startswith("sqlite://")
    if sqlite:
        connect_args = {"check_same_thread": False}
    engine = create_engine(normalized_url, future=True, pool_pre_ping=True, connect_args=connect_args)
    if sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:  # type: ignore[no-untyped-def]
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute(f"PRAGMA busy_timeout={statement_timeout_ms}")
            finally:
                cursor.close()
    return engine


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


def assert_database_reachable(engine: Engine) -> None:
    with engine.connect() as connection:
        connection.execute(text("select 1")).scalar_one()
