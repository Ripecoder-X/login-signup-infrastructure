"""SQLAlchemy database extension and session management.

Uses plain SQLAlchemy 2.0 (no Flask-SQLAlchemy) to keep the auth core
independent of Flask and portable across providers.
"""

from typing import Generator, Optional

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


_engine: Optional[Engine] = None
_session_factory: Optional[sessionmaker] = None


def init_db(database_url: str) -> sessionmaker:
    """Initialize the SQLAlchemy engine and session factory."""
    global _engine, _session_factory
    _engine = create_engine(database_url, pool_pre_ping=True, pool_recycle=1800)
    _session_factory = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _session_factory


def get_engine() -> Engine:
    if _engine is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    return _engine


def get_session() -> Generator[Session, None, None]:
    if _session_factory is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    session = _session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def dispose_db() -> None:
    global _engine
    if _engine is not None:
        _engine.dispose()
        _engine = None
