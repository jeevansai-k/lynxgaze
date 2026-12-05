"""Retries, circuit breaker and per-tool concurrency inside real scans."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path

import pytest

from lynxgaze.classify import normalize
from lynxgaze.config import Settings
from lynxgaze.context import AppContext
from lynxgaze.domain import LegalBasis, RunStatus, ScanStatus, SeedType, utcnow
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.guardrails import consent
from lynxgaze.storage.models import ToolRun

from ..fakes import FakeAdapter, account_finding, fake_maigret, fake_sherlock

PURPOSE = "testing retries and the circuit breaker"


def _request(user: str = "mozilla", **kw: object) -> ScanRequest:
    return ScanRequest(
        normalize(user, SeedType.USERNAME), PURPOSE, LegalBasis.OTHER, use_cache=False, **kw
    )  # type: ignore[arg-type]


@pytest.fixture
def ctx(app_ctx: AppContext) -> AppContext:
    consent.accept(app_ctx.db, app_ctx.operator)
    return app_ctx


def _orch(ctx: AppContext, *adapters: FakeAdapter) -> tuple[Orchestrator, list[float]]:
    orch = Orchestrator(ctx, {a.name: a for a in adapters})
    delays: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        delays.append(seconds)

    orch.sleep = fake_sleep
    orch.rand = lambda: 1.0
    orch.engine_timeout_margin = 0.2
    return orch, delays


async def test_transient_failures_are_retried_with_backoff(ctx: AppContext) -> None:
    adapter = FakeAdapter(
        "a",
        "flaky:2",
        findings=[account_finding("a", "x.com", "mozilla")],
        retries=3,
        retry_backoff_seconds=2,
    )
    orch, delays = _orch(ctx, adapter)
    outcome = await orch.scan(_request())
    assert outcome.status is ScanStatus.COMPLETED
    assert adapter.calls == 3
    assert delays == [2.0, 4.0]  # exponential: 2s, then 4s (jitter fixed at max)
    (tool,) = outcome.tools
    assert tool.status is RunStatus.OK
    assert "succeeded on attempt 3" in (tool.error or "")
    with ctx.db.session() as s:
        run = s.query(ToolRun).one()
        assert run.stats["attempts"] == 3
        assert len(run.artifacts) == 1  # same output each attempt, stored once


async def test_retries_stop_at_the_limit(ctx: AppContext) -> None:
    adapter = FakeAdapter("a", "flaky:10", retries=2, retry_backoff_seconds=1)
    orch, delays = _orch(ctx, adapter)
    outcome = await orch.scan(_request())
    assert adapter.calls == 3
    assert len(delays) == 2
    assert outcome.tools[0].status is RunStatus.FAILED
    assert outcome.status is ScanStatus.COMPLETED_DEGRADED


@pytest.mark.parametrize("behaviour", ["fail", "crash", "hang"])
async def test_permanent_failures_and_timeouts_are_not_retried(
    ctx: AppContext, behaviour: str
) -> None:
    adapter = FakeAdapter("a", behaviour, retries=3)
    orch, delays = _orch(ctx, adapter)
    await orch.scan(_request())
    assert adapter.calls == 1
    assert delays == []


async def test_circuit_opens_after_repeated_failures_and_recovers(ctx: AppContext) -> None:
    ctx.settings.circuit_breaker.failure_threshold = 2
    ctx.settings.circuit_breaker.cooldown_minutes = 10
    broken = FakeAdapter("broken", "fail")
    healthy = FakeAdapter("healthy", findings=[account_finding("healthy", "x.com", "mozilla")])
    orch, _ = _orch(ctx, broken, healthy)
    start = utcnow()
    orch.now = lambda: start

    for _ in range(2):
        await orch.scan(_request())
    assert broken.calls == 2

    third = await orch.scan(_request())
    statuses = {t.adapter: t for t in third.tools}
    assert broken.calls == 2  # skipped, not run
    assert statuses["broken"].status is RunStatus.SKIPPED
    assert "circuit open after 2 consecutive failures" in (statuses["broken"].error or "")
    assert statuses["healthy"].status is RunStatus.OK
    assert third.status is ScanStatus.COMPLETED_DEGRADED

    # After the cooldown one trial run happens; it succeeds and closes the circuit.
    broken.behaviour = "ok"
    orch.now = lambda: start + timedelta(minutes=11)
    fourth = await orch.scan(_request())
    assert broken.calls == 3
    assert fourth.status is ScanStatus.COMPLETED
    assert orch.breaker.status("broken", start + timedelta(minutes=11)).consecutive_failures == 0


async def test_one_run_per_tool_at_a_time_across_scans(ctx: AppContext) -> None:
    adapter = FakeAdapter("a", delay=0.2, max_concurrent_runs=1)
    orch, _ = _orch(ctx, adapter)
    await asyncio.gather(orch.scan(_request("alice")), orch.scan(_request("bob")))
    assert adapter.calls == 2
    assert adapter.max_running == 1


async def test_real_adapter_retries_a_tool_that_failed_to_start(
    offline_settings: Settings, tools_bin: Path, tmp_path: Path
) -> None:
    offline_settings.adapters["sherlock"].retries = 1
    offline_settings.adapters["sherlock"].retry_backoff_seconds = 0
    ctx = AppContext.create(offline_settings)
    consent.accept(ctx.db, ctx.operator)
    try:
        fake_sherlock(tools_bin, f"flaky:{tmp_path / 'sherlock-calls'}")
        fake_maigret(tools_bin)
        outcome = await Orchestrator(ctx).scan(_request())
        by_tool = {t.adapter: t for t in outcome.tools}
        assert by_tool["sherlock"].status is RunStatus.OK
        assert by_tool["sherlock"].findings == 461  # one row withheld (7Cups)
        assert "attempt 1: no CSV report (exit 1)" in (by_tool["sherlock"].error or "")
        assert outcome.status is ScanStatus.COMPLETED
    finally:
        ctx.close()
