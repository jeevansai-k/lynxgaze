"""Application context: settings, logging, database and stores, built once per process."""

from __future__ import annotations

import getpass
from dataclasses import dataclass
from pathlib import Path

from lynxgaze.config import Settings, load_settings
from lynxgaze.guardrails.audit import AuditLog
from lynxgaze.log import configure_logging
from lynxgaze.storage.artifacts import ArtifactStore
from lynxgaze.storage.db import Database


@dataclass
class AppContext:
    settings: Settings
    db: Database
    artifacts: ArtifactStore
    audit: AuditLog
    operator: str

    @classmethod
    def create(cls, settings: Settings, *, migrate: bool = True) -> AppContext:
        configure_logging(settings.log)
        # Personal data lives here: readable by the owner only.
        settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        db = Database(settings.resolved_database_url)
        if migrate:
            db.migrate()
        operator = settings.operator or getpass.getuser()
        return cls(
            settings=settings,
            db=db,
            artifacts=ArtifactStore(settings.artifacts_dir),
            audit=AuditLog(db),
            operator=operator,
        )

    @classmethod
    def from_config(cls, config_path: Path | None = None) -> AppContext:
        return cls.create(load_settings(config_path))

    def close(self) -> None:
        self.db.dispose()
