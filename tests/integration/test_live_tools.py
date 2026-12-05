"""Live tests against the real tools and real websites.

Skipped by default. Run with: uv run pytest -m network
They need the pinned tools installed (see scripts/install-tools.sh) and internet
access, and they can fail when a website changes; that is what they are for.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from lynxgaze.classify import normalize
from lynxgaze.config import load_settings
from lynxgaze.context import AppContext
from lynxgaze.domain import HealthState, LegalBasis, RunStatus, SeedType
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.guardrails import consent

pytestmark = pytest.mark.network

# A public organization account on a site both tools check the same way. (GitHub
# blocks some networks with HTTP 403, which would make this test flaky.)
SEED = "mozilla"
SITE = "DailyMotion"


@pytest.fixture
def live_ctx(tmp_path: Path):  # type: ignore[no-untyped-def]
    settings = load_settings(
        data_dir=tmp_path / "data",
        operator="live-test",
        adapters={
            "sherlock": {"timeout_seconds": 120, "options": {"sites": [SITE], "site_timeout": 20}},
            "maigret": {"timeout_seconds": 120, "options": {"sites": [SITE], "site_timeout": 20}},
        },
    )
    ctx = AppContext.create(settings)
    consent.accept(ctx.db, ctx.operator)
    yield ctx
    ctx.close()


@pytest.mark.parametrize("tool", ["sherlock", "maigret"])
def test_real_tool_is_installed_and_finds_a_known_account(live_ctx: AppContext, tool: str) -> None:
    orch = Orchestrator(live_ctx)
    health = {h.adapter: h for h in asyncio.run(orch.health())}
    if health[tool].state is HealthState.UNAVAILABLE:
        pytest.skip(f"{tool} not installed")
    outcome = asyncio.run(
        orch.scan(
            ScanRequest(
                normalize(SEED, SeedType.USERNAME),
                "live integration test of a public organization handle",
                LegalBasis.RESEARCH_JOURNALISM,
                tools=(tool,),
                use_cache=False,
            )
        )
    )
    (result,) = outcome.tools
    assert result.status is RunStatus.OK, result.error
    assert result.findings >= 1
