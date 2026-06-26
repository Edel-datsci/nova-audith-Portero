from __future__ import annotations

from dataclasses import dataclass
from types import TracebackType

from sqlalchemy.orm import Session, sessionmaker


@dataclass
class SqlAlchemyUnitOfWork:
    session_factory: sessionmaker[Session]
    session: Session | None = None

    def __enter__(self) -> SqlAlchemyUnitOfWork:
        self.session = self.session_factory()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self.session is None:
            return
        if exc_type is None:
            self.session.commit()
        else:
            self.session.rollback()
        self.session.close()
        self.session = None

