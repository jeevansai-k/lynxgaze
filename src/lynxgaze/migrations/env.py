"""Alembic environment. The engine is passed in by lynxgaze.storage.db.migrate()."""

from __future__ import annotations

from alembic import context
from sqlalchemy import Engine

from lynxgaze.storage.db import make_engine
from lynxgaze.storage.models import Base

config = context.config
target_metadata = Base.metadata


def _engine() -> Engine:
    engine = config.attributes.get("engine")
    if isinstance(engine, Engine):
        return engine
    url = config.get_main_option("sqlalchemy.url")
    if not url:
        raise RuntimeError("no engine passed and no sqlalchemy.url configured")
    return make_engine(url)


def run_migrations() -> None:
    engine = _engine()
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=connection.dialect.name == "sqlite",
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()
        connection.commit()


run_migrations()
