from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext

from lynxgaze.context import AppContext
from lynxgaze.storage.models import Base


def test_migrations_match_models(app_ctx: AppContext) -> None:
    with app_ctx.db.engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []


def test_migrate_is_idempotent(app_ctx: AppContext) -> None:
    app_ctx.db.migrate()
    app_ctx.db.migrate()


def test_concurrent_starts_migrate_once(database_url: str | None) -> None:
    """Web, worker and CLI containers start together against one PostgreSQL."""
    if database_url is None:
        pytest.skip("needs LYNX_TEST_DATABASE_URL (PostgreSQL)")
    from sqlalchemy import text

    from lynxgaze.storage.db import Database

    databases = [Database(database_url) for _ in range(4)]
    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            for future in [pool.submit(db.migrate) for db in databases]:
                future.result()
        with databases[0].engine.connect() as conn:
            versions = conn.execute(text("SELECT version_num FROM alembic_version")).all()
        assert len(versions) == 1
    finally:
        for db in databases:
            db.dispose()
