from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from lynxgaze.config import Settings, load_settings

if TYPE_CHECKING:
    from lynxgaze.context import AppContext
    from lynxgaze.reports.model import Report

FIXTURES = Path(__file__).parent / "fixtures"
#: A PostgreSQL server URL (e.g. postgresql+psycopg://user:pw@127.0.0.1/postgres).
#: When set, every test that uses the `settings` fixtures gets a fresh database
#: on that server instead of SQLite. Read before `_isolate_env` clears LYNX_*.
TEST_DATABASE_URL = os.environ.get("LYNX_TEST_DATABASE_URL")


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep the developer's LYNX_* variables and config files out of tests."""
    for key in list(os.environ):
        if key.startswith("LYNX_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def database_url() -> Iterator[str | None]:
    """None (SQLite in the data dir), or a throwaway PostgreSQL database."""
    if not TEST_DATABASE_URL:
        yield None
        return
    import uuid

    from sqlalchemy import create_engine, make_url, text

    name = f"lynx_test_{uuid.uuid4().hex[:16]}"
    admin = create_engine(TEST_DATABASE_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield make_url(TEST_DATABASE_URL).set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture
def settings(tmp_path: Path, database_url: str | None) -> Settings:
    return load_settings(data_dir=tmp_path / "data", operator="tester", database_url=database_url)


@pytest.fixture
def app_ctx(settings: Settings) -> Iterator[AppContext]:
    from lynxgaze.context import AppContext

    ctx = AppContext.create(settings)
    yield ctx
    ctx.close()


@pytest.fixture
def tools_bin(tmp_path: Path) -> Path:
    path = tmp_path / "toolbin"
    path.mkdir()
    return path


@pytest.fixture
def offline_settings(tmp_path: Path, tools_bin: Path, database_url: str | None) -> Settings:
    """Settings whose tools are the fake binaries in `tools_bin`."""
    return load_settings(
        data_dir=tmp_path / "data",
        operator="tester",
        database_url=database_url,
        sandbox={"tools_bin_dirs": [str(tools_bin)], "kill_grace_seconds": 0.5},
        adapters={
            "sherlock": {"timeout_seconds": 20, "binary": str(tools_bin / "sherlock")},
            "maigret": {"timeout_seconds": 20, "binary": str(tools_bin / "maigret")},
        },
    )


@pytest.fixture
def report(offline_settings: Settings, tools_bin: Path) -> Iterator[Report]:
    """A report built from a full offline scan (real adapters, fake binaries)."""
    import asyncio

    from lynxgaze.classify import normalize
    from lynxgaze.context import AppContext
    from lynxgaze.domain import LegalBasis, SeedType
    from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
    from lynxgaze.guardrails import consent
    from lynxgaze.reports.model import build_report
    from lynxgaze.storage import repo

    from .fakes import fake_maigret, fake_sherlock

    fake_sherlock(tools_bin)
    fake_maigret(tools_bin)
    ctx = AppContext.create(offline_settings)
    consent.accept(ctx.db, ctx.operator)
    try:
        outcome = asyncio.run(
            Orchestrator(ctx).scan(
                ScanRequest(
                    normalize("mozilla", SeedType.USERNAME),
                    "report rendering test",
                    LegalBasis.OTHER,
                )
            )
        )
        with ctx.db.session() as s:
            scan = repo.get_scan(s, outcome.scan_id)
            assert scan is not None
            yield build_report(s, scan)
    finally:
        ctx.close()
