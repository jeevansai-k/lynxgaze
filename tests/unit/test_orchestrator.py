"""Engine tests: fault isolation, caching, policy and the full offline pipeline."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import select

from lynxgaze.classify import normalize
from lynxgaze.config import Settings
from lynxgaze.context import AppContext
from lynxgaze.domain import LegalBasis, Polarity, RunStatus, ScanStatus, SeedType
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.guardrails import consent
from lynxgaze.guardrails.audit import verify_chain
from lynxgaze.storage.models import Assessment, AuditEvent, Scan, ToolRun

from ..fakes import FakeAdapter, account_finding, fake_maigret, fake_sherlock

PURPOSE = "testing the scan engine end to end"


def _request(
    value: str = "mozilla", seed_type: SeedType = SeedType.USERNAME, **kw: object
) -> ScanRequest:
    return ScanRequest(
        seed=normalize(value, seed_type),
        purpose=PURPOSE,
        legal_basis=LegalBasis.OTHER,
        **kw,  # type: ignore[arg-type]
    )


@pytest.fixture
def ctx(app_ctx: AppContext) -> AppContext:
    consent.accept(app_ctx.db, app_ctx.operator)
    return app_ctx


@pytest.fixture
def offline_ctx(offline_settings: Settings) -> Iterator[AppContext]:
    ctx = AppContext.create(offline_settings)
    consent.accept(ctx.db, ctx.operator)
    yield ctx
    ctx.close()


async def test_one_broken_tool_never_fails_the_scan(ctx: AppContext) -> None:
    good = FakeAdapter("good", findings=[account_finding("good", "x.com", "mozilla")])
    adapters = {
        "good": good,
        "crash": FakeAdapter("crash", "crash"),
        "hang": FakeAdapter("hang", "hang"),
        "missing": FakeAdapter("missing", "unavailable"),
    }
    orch = Orchestrator(ctx, adapters)
    orch.engine_timeout_margin = 0.2
    outcome = await orch.scan(_request())
    assert outcome.status is ScanStatus.COMPLETED_DEGRADED
    statuses = {t.adapter: t.status for t in outcome.tools}
    assert statuses == {
        "good": RunStatus.OK,
        "crash": RunStatus.FAILED,
        "hang": RunStatus.TIMEOUT,
        "missing": RunStatus.SKIPPED,
    }
    with ctx.db.session() as s:
        assert s.scalars(select(Assessment)).all()  # the good tool's result was kept
        assert s.get(Scan, outcome.scan_id).status == "completed_degraded"  # type: ignore[union-attr]


async def test_all_tools_ok_is_completed_and_audited(ctx: AppContext) -> None:
    adapters = {
        "a": FakeAdapter("a", findings=[account_finding("a", "x.com", "mozilla")]),
        "b": FakeAdapter("b", findings=[account_finding("b", "x.com", "Mozilla")]),
    }
    outcome = await Orchestrator(ctx, adapters).scan(_request())
    assert outcome.status is ScanStatus.COMPLETED
    with ctx.db.session() as s:
        actions = [e.action for e in s.scalars(select(AuditEvent).order_by(AuditEvent.seq))]
        assessment = s.scalars(select(Assessment)).one()
    assert actions[-2:] == ["scan.start", "scan.finish"]
    assert assessment.status == "corroborated"
    assert verify_chain(ctx.db).ok


async def test_cache_reuses_results_until_disabled(ctx: AppContext) -> None:
    adapter = FakeAdapter("a", findings=[account_finding("a", "x.com", "mozilla")])
    orch = Orchestrator(ctx, {"a": adapter})
    first = await orch.scan(_request())
    second = await orch.scan(_request())
    third = await orch.scan(_request(use_cache=False))
    assert adapter.calls == 2
    assert [t.cache_hit for t in (first.tools + second.tools + third.tools)] == [False, True, False]
    with ctx.db.session() as s:
        cached = s.scalars(select(ToolRun).where(ToolRun.cached_from.is_not(None))).one()
        assert cached.findings and cached.artifacts


async def test_failed_runs_are_not_cached(ctx: AppContext) -> None:
    adapter = FakeAdapter("a", "crash")
    orch = Orchestrator(ctx, {"a": adapter})
    await orch.scan(_request())
    await orch.scan(_request())
    assert adapter.calls == 2


async def test_out_of_scope_domain_is_refused_and_audited(ctx: AppContext) -> None:
    outcome = await Orchestrator(ctx, {}).scan(_request("example.org", SeedType.DOMAIN))
    assert outcome.status is ScanStatus.REFUSED
    assert "outside every active scope" in (outcome.refused_reason or "")
    with ctx.db.session() as s:
        assert (
            s.scalars(select(AuditEvent.action).order_by(AuditEvent.seq.desc())).first()
            == "scan.refused"
        )


async def test_scan_requires_consent(app_ctx: AppContext) -> None:
    with pytest.raises(consent.ConsentRequiredError):
        await Orchestrator(app_ctx, {}).scan(_request())


async def test_unknown_tool_name_is_rejected(ctx: AppContext) -> None:
    with pytest.raises(ValueError, match="unknown tool"):
        await Orchestrator(ctx, {}).scan(_request(tools=("nope",)))


async def test_seed_type_without_tools_completes_with_warning(ctx: AppContext) -> None:
    outcome = await Orchestrator(ctx, {"a": FakeAdapter("a")}).scan(
        _request("+14155552671", SeedType.PHONE)
    )
    assert outcome.status is ScanStatus.COMPLETED
    assert outcome.tools == []
    assert any("no enabled tool" in w for w in outcome.warnings)


async def test_full_pipeline_with_real_adapters_and_fake_binaries(
    offline_ctx: AppContext, tools_bin: Path
) -> None:
    fake_sherlock(tools_bin)
    fake_maigret(tools_bin)
    outcome = await Orchestrator(offline_ctx).scan(_request())
    assert outcome.status is ScanStatus.COMPLETED, outcome.tools
    by_tool = {t.adapter: t for t in outcome.tools}
    assert by_tool["sherlock"].findings == 461  # one row withheld (7Cups)
    assert by_tool["maigret"].findings == 48
    with offline_ctx.db.session() as s:
        statuses = [a.status for a in s.scalars(select(Assessment))]
        runs = s.scalars(select(ToolRun)).all()
        assert all(r.tool_version for r in runs)
        assert all(len(r.artifacts) == 3 for r in runs)  # stdout, stderr, report
        for r in runs:
            for a in r.artifacts:
                assert offline_ctx.artifacts.exists(a.sha256)
    assert statuses.count("corroborated") > 10
    assert "contested" in statuses and "unverified" in statuses


@pytest.mark.parametrize(
    ("tool", "mode", "expected"),
    [
        ("sherlock", "offline", RunStatus.PARTIAL),
        ("sherlock", "crash", RunStatus.FAILED),
        ("sherlock", "drift", RunStatus.FAILED),
        ("sherlock", "hang", RunStatus.TIMEOUT),
        ("maigret", "hang", RunStatus.TIMEOUT),
    ],
)
async def test_real_adapter_failures_degrade_the_scan(
    offline_settings: Settings, tools_bin: Path, tool: str, mode: str, expected: RunStatus
) -> None:
    offline_settings.adapters[tool].timeout_seconds = 2
    ctx = AppContext.create(offline_settings)
    consent.accept(ctx.db, ctx.operator)
    try:
        fake_sherlock(tools_bin, mode if tool == "sherlock" else "ok")
        fake_maigret(tools_bin, mode if tool == "maigret" else "ok")
        outcome = await Orchestrator(ctx).scan(_request())
        by_tool = {t.adapter: t for t in outcome.tools}
        assert outcome.status is ScanStatus.COMPLETED_DEGRADED
        assert by_tool[tool].status is expected
        other = "maigret" if tool == "sherlock" else "sherlock"
        assert by_tool[other].status is RunStatus.OK
        assert by_tool[tool].error
    finally:
        ctx.close()


async def test_missing_binary_is_reported_as_skipped(
    offline_ctx: AppContext, tools_bin: Path
) -> None:
    fake_maigret(tools_bin)  # no sherlock binary
    outcome = await Orchestrator(offline_ctx).scan(_request())
    by_tool = {t.adapter: t for t in outcome.tools}
    assert by_tool["sherlock"].status is RunStatus.SKIPPED
    assert by_tool["maigret"].status is RunStatus.OK
    assert outcome.status is ScanStatus.COMPLETED_DEGRADED
    assert Polarity.POSITIVE  # keep import used
