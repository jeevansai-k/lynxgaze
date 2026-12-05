from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from lynxgaze.config import Settings, load_settings

if TYPE_CHECKING:
    from lynxgaze.context import AppContext

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep the developer's LYNX_* variables and config files out of tests."""
    for key in list(os.environ):
        if key.startswith("LYNX_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return load_settings(data_dir=tmp_path / "data", operator="tester")


@pytest.fixture
def app_ctx(settings: Settings) -> Iterator[AppContext]:
    from lynxgaze.context import AppContext

    ctx = AppContext.create(settings)
    yield ctx
    ctx.close()
