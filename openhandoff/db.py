"""Database engine/session setup."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from .models import Base


def _ensure_sqlite_dir(db_url: str) -> None:
    prefix = "sqlite:///"
    if not db_url.startswith(prefix):
        return
    raw = db_url[len(prefix):]
    if not raw or raw == ":memory:":
        return
    Path(raw).parent.mkdir(parents=True, exist_ok=True)


class Database:
    def __init__(self, db_url: str):
        _ensure_sqlite_dir(db_url)
        connect_args = (
            {"check_same_thread": False} if db_url.startswith("sqlite") else {}
        )
        self.engine = create_engine(db_url, connect_args=connect_args)
        self.session_factory = sessionmaker(
            bind=self.engine, expire_on_commit=False
        )
        Base.metadata.create_all(self.engine)

    def session(self) -> Session:
        return self.session_factory()