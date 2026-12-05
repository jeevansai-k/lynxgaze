from __future__ import annotations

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
