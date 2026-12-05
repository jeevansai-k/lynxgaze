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


def test_real_holehe_runs_on_a_reserved_address(live_ctx: AppContext) -> None:
    """Holehe against test@example.com (IANA-reserved; nobody owns it)."""
    orch = Orchestrator(live_ctx)
    health = {h.adapter: h for h in asyncio.run(orch.health())}
    if health["holehe"].state is HealthState.UNAVAILABLE:
        pytest.skip("holehe not installed")
    outcome = asyncio.run(
        orch.scan(
            ScanRequest(
                normalize("test@example.com", SeedType.EMAIL),
                "live integration test on a reserved address",
                LegalBasis.RESEARCH_JOURNALISM,
                use_cache=False,
            )
        )
    )
    (result,) = outcome.tools
    assert result.status in {RunStatus.OK, RunStatus.PARTIAL}, result.error
    assert result.findings > 50


def test_real_whatsmyname_check(live_ctx: AppContext) -> None:
    live_ctx.settings.adapters["whatsmyname"].enabled = True
    live_ctx.settings.adapters["whatsmyname"].options["sites"] = ["Bandcamp", "BandLab"]
    orch = Orchestrator(live_ctx)
    health = {h.adapter: h for h in asyncio.run(orch.health())}
    if health["whatsmyname"].state is HealthState.UNAVAILABLE:
        pytest.skip("WhatsMyName dataset not installed")
    outcome = asyncio.run(
        orch.scan(
            ScanRequest(
                normalize(SEED, SeedType.USERNAME),
                "live integration test of a public organization handle",
                LegalBasis.RESEARCH_JOURNALISM,
                tools=("whatsmyname",),
                use_cache=False,
            )
        )
    )
    (result,) = outcome.tools
    assert result.status is RunStatus.OK, result.error
    assert result.findings == 2


@pytest.fixture
def infra_live_ctx(tmp_path: Path):  # type: ignore[no-untyped-def]
    settings = load_settings(
        data_dir=tmp_path / "data",
        operator="live-test",
        scope={
            "scopes": [
                {
                    "name": "iana-reserved",
                    "authorization_ref": "IANA-reserved test domain",
                    "domains": ["example.com"],
                    "cidrs": ["8.8.8.0/24"],
                }
            ]
        },
        adapters={
            "amass": {"options": {"idle_timeout_minutes": 1}},
            "theHarvester": {"options": {"sources": ["crt-name", "thc"], "limit": 100}},
        },
    )
    ctx = AppContext.create(settings)
    consent.accept(ctx.db, ctx.operator)
    yield ctx
    ctx.close()


@pytest.mark.parametrize(
    ("seed", "seed_type", "tool"),
    [
        ("example.com", SeedType.DOMAIN, "rdap"),
        ("8.8.8.8", SeedType.IP, "rdap"),
        ("example.com", SeedType.DOMAIN, "dnsrecords"),
        ("example.com", SeedType.DOMAIN, "theHarvester"),
        ("example.com", SeedType.DOMAIN, "amass"),
    ],
)
def test_real_infrastructure_tool(
    infra_live_ctx: AppContext, seed: str, seed_type: SeedType, tool: str
) -> None:
    orch = Orchestrator(infra_live_ctx)
    health = {h.adapter: h for h in asyncio.run(orch.health())}
    if health[tool].state is HealthState.UNAVAILABLE:
        pytest.skip(f"{tool} not installed")
    outcome = asyncio.run(
        orch.scan(
            ScanRequest(
                normalize(seed, seed_type),
                "live integration test on reserved/public registry targets",
                LegalBasis.AUTHORIZED_ENGAGEMENT,
                tools=(tool,),
                use_cache=False,
            )
        )
    )
    (result,) = outcome.tools
    assert result.status in {RunStatus.OK, RunStatus.PARTIAL}, result.error
    assert result.findings >= 1


@pytest.mark.parametrize(
    ("tool", "secret", "seed", "seed_type"),
    [
        ("shodan", "SHODAN_API_KEY", "8.8.8.8", SeedType.IP),
        ("censys", "CENSYS_API_TOKEN", "8.8.8.8", SeedType.IP),
        ("virustotal", "VIRUSTOTAL_API_KEY", "example.com", SeedType.DOMAIN),
    ],
)
def test_real_api_tool(
    infra_live_ctx: AppContext, tool: str, secret: str, seed: str, seed_type: SeedType
) -> None:
    """Runs only with a real key in LYNX_SECRET_<NAME>; spends one request."""
    import os

    if not os.environ.get(f"LYNX_SECRET_{secret}"):
        pytest.skip(f"LYNX_SECRET_{secret} not set")
    outcome = asyncio.run(
        Orchestrator(infra_live_ctx).scan(
            ScanRequest(
                normalize(seed, seed_type),
                "live API test on public registry targets",
                LegalBasis.AUTHORIZED_ENGAGEMENT,
                tools=(tool,),
                use_cache=False,
            )
        )
    )
    (result,) = outcome.tools
    assert result.status is RunStatus.OK, result.error
