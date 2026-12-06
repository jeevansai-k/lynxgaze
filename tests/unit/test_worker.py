"""Queued scans and the background worker (M6)."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, update

from lynxgaze.classify import normalize
from lynxgaze.config import ScopeDefinition, Settings, WorkerSettings
from lynxgaze.context import AppContext
from lynxgaze.domain import JobStatus, LegalBasis, ScanStatus, SeedType, utcnow
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.engine.queue import ClaimedJob, JobQueue
from lynxgaze.guardrails import consent
from lynxgaze.guardrails.audit import verify_chain
from lynxgaze.storage.models import AuditEvent, Job, Scan, ToolRun
from lynxgaze.worker import Worker

from ..fakes import FakeAdapter, account_finding, fake_sherlock

PURPOSE = "testing the worker queue end to end"
FAST = WorkerSettings(
    poll_seconds=0.05,
    heartbeat_seconds=0.05,
    stale_after_seconds=1,
    shutdown_grace_seconds=0.2,
)


def _request(value: str = "mozilla", **kw: object) -> ScanRequest:
    return ScanRequest(
        seed=normalize(value, SeedType.USERNAME),
        purpose=PURPOSE,
        legal_basis=LegalBasis.OTHER,
        **kw,  # type: ignore[arg-type]
    )


@pytest.fixture
def ctx(app_ctx: AppContext) -> AppContext:
    consent.accept(app_ctx.db, app_ctx.operator)
    app_ctx.settings.worker = FAST
    return app_ctx


def _scan(ctx: AppContext, scan_id: str) -> Scan:
    with ctx.db.session() as s:
        scan = s.get(Scan, scan_id)
        assert scan is not None
        return scan


def _job(ctx: AppContext, scan_id: str) -> Job:
    with ctx.db.session() as s:
        job = s.scalars(select(Job).where(Job.scan_id == scan_id)).one()
        return job


def _actions(ctx: AppContext, scan_id: str) -> list[str]:
    with ctx.db.session() as s:
        return list(
            s.scalars(
                select(AuditEvent.action)
                .where(AuditEvent.subject_ref == scan_id)
                .order_by(AuditEvent.seq)
            )
        )


async def _until(predicate: object, timeout: float = 10.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():  # type: ignore[operator]
        if loop.time() > deadline:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.02)


async def test_submitted_scan_is_queued_then_run_by_the_worker(ctx: AppContext) -> None:
    adapter = FakeAdapter("a", findings=[account_finding("a", "x.com", "mozilla")])
    orch = Orchestrator(ctx, {"a": adapter})
    submitted = orch.submit(_request())
    assert submitted.status is ScanStatus.PENDING
    assert _scan(ctx, submitted.scan_id).status == ScanStatus.PENDING
    assert _job(ctx, submitted.scan_id).status == JobStatus.QUEUED
    assert adapter.calls == 0  # nothing runs in the web process

    worker = Worker(ctx, orch, name="w1")
    await worker.run(once=True)
    assert worker.processed == 1 and adapter.calls == 1
    scan = _scan(ctx, submitted.scan_id)
    assert scan.status == ScanStatus.COMPLETED and scan.finished_at is not None
    job = _job(ctx, submitted.scan_id)
    assert job.status == JobStatus.DONE and job.worker == "w1" and job.attempts == 1
    assert _actions(ctx, submitted.scan_id) == ["scan.queued", "scan.start", "scan.finish"]
    assert verify_chain(ctx.db).ok


def test_refused_submission_creates_no_job(ctx: AppContext) -> None:
    orch = Orchestrator(ctx, {})
    refused = orch.submit(
        ScanRequest(normalize("example.com", SeedType.DOMAIN), PURPOSE, LegalBasis.OTHER)
    )
    assert refused.status is ScanStatus.REFUSED and refused.refused_reason
    with ctx.db.session() as s:
        assert s.scalars(select(Job)).all() == []


async def test_policy_is_checked_again_when_the_job_runs(ctx: AppContext) -> None:
    ctx.settings.scope.scopes.append(
        ScopeDefinition(name="lab", authorization_ref="SOW-1", domains=["example.com"])  # type: ignore[list-item]
    )
    adapter = FakeAdapter("infra")
    adapter.seed_types = frozenset({SeedType.DOMAIN})  # type: ignore[misc]
    orch = Orchestrator(ctx, {"infra": adapter})
    submitted = orch.submit(
        ScanRequest(
            normalize("example.com", SeedType.DOMAIN), PURPOSE, LegalBasis.AUTHORIZED_ENGAGEMENT
        )
    )
    assert submitted.status is ScanStatus.PENDING
    ctx.settings.scope.scopes.clear()  # the authorization ended while the job waited
    await Worker(ctx, orch).run(once=True)
    scan = _scan(ctx, submitted.scan_id)
    assert scan.status == ScanStatus.REFUSED and scan.refusal_reason
    assert adapter.calls == 0
    assert _actions(ctx, submitted.scan_id) == ["scan.queued", "scan.refused"]


async def test_cancelled_queued_scan_never_runs(ctx: AppContext) -> None:
    adapter = FakeAdapter("a")
    orch = Orchestrator(ctx, {"a": adapter})
    submitted = orch.submit(_request())
    assert JobQueue(ctx.db).cancel(submitted.scan_id, actor="tester") == "cancelled"
    await Worker(ctx, orch).run(once=True)
    assert adapter.calls == 0
    assert _scan(ctx, submitted.scan_id).status == ScanStatus.CANCELLED
    assert _job(ctx, submitted.scan_id).status == JobStatus.CANCELLED
    assert JobQueue(ctx.db).cancel(submitted.scan_id, actor="tester") == "not_active"


async def test_cancel_stops_a_running_scan(ctx: AppContext) -> None:
    adapter = FakeAdapter("slow", "hang", timeout_seconds=60)
    orch = Orchestrator(ctx, {"slow": adapter})
    submitted = orch.submit(_request())
    stop = asyncio.Event()
    worker = Worker(ctx, orch)
    done: list[JobStatus] = []
    worker.on_job_done = lambda job, status: done.append(status)
    runner = asyncio.create_task(worker.run(stop))
    await _until(lambda: adapter.running == 1)
    assert JobQueue(ctx.db).cancel(submitted.scan_id, actor="tester") == "requested"
    await _until(lambda: done)
    stop.set()
    await runner
    assert done == [JobStatus.CANCELLED]
    assert _scan(ctx, submitted.scan_id).status == ScanStatus.CANCELLED
    job = _job(ctx, submitted.scan_id)
    assert job.status == JobStatus.CANCELLED and job.error == "cancelled by the operator"
    assert "scan.cancel" in _actions(ctx, submitted.scan_id)
    assert verify_chain(ctx.db).ok


def _tool_processes(marker: Path) -> list[int]:
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if str(marker).encode() in cmdline:
            found.append(int(entry.name))
    return found


async def test_cancel_kills_the_tool_process(offline_settings: Settings, tools_bin: Path) -> None:
    fake_sherlock(tools_bin, mode="hang")
    offline_settings.worker = FAST
    offline_settings.adapters["sherlock"].timeout_seconds = 120
    ctx = AppContext.create(offline_settings)
    try:
        consent.accept(ctx.db, ctx.operator)
        orch = Orchestrator(ctx)
        submitted = orch.submit(_request(tools=("sherlock",)))
        stop = asyncio.Event()
        runner = asyncio.create_task(Worker(ctx, orch).run(stop))
        await _until(lambda: _tool_processes(tools_bin / "sherlock"))
        JobQueue(ctx.db).cancel(submitted.scan_id, actor="tester")
        await _until(lambda: _scan(ctx, submitted.scan_id).status == ScanStatus.CANCELLED)
        await _until(lambda: not _tool_processes(tools_bin / "sherlock"), timeout=15)
        stop.set()
        await runner
    finally:
        ctx.close()


async def test_shutdown_cancels_scans_that_outlive_the_grace_period(ctx: AppContext) -> None:
    adapter = FakeAdapter("slow", "hang", timeout_seconds=60)
    orch = Orchestrator(ctx, {"slow": adapter})
    submitted = orch.submit(_request())
    stop = asyncio.Event()
    worker = Worker(ctx, orch, name="w9")
    runner = asyncio.create_task(worker.run(stop))
    await _until(lambda: adapter.running == 1)
    stop.set()
    await asyncio.wait_for(runner, timeout=10)
    job = _job(ctx, submitted.scan_id)
    assert job.status == JobStatus.CANCELLED and job.error == "worker w9 stopped"
    assert _scan(ctx, submitted.scan_id).status == ScanStatus.CANCELLED


def test_jobs_of_a_dead_worker_are_failed(ctx: AppContext) -> None:
    orch = Orchestrator(ctx, {"a": FakeAdapter("a")})
    submitted = orch.submit(_request())
    queue = JobQueue(ctx.db)
    claimed = queue.claim("dead-worker", now=utcnow() - timedelta(minutes=10))
    assert claimed is not None and claimed.scan_id == submitted.scan_id
    assert queue.recover_stale(stale_after=timedelta(minutes=1), actor="t") == [submitted.scan_id]
    assert _scan(ctx, submitted.scan_id).status == ScanStatus.FAILED
    job = _job(ctx, submitted.scan_id)
    assert job.status == JobStatus.FAILED and "dead-worker" in (job.error or "")
    assert "scan.lost" in _actions(ctx, submitted.scan_id)
    assert queue.recover_stale(stale_after=timedelta(minutes=1), actor="t") == []


def test_each_job_is_claimed_once_by_concurrent_workers(ctx: AppContext) -> None:
    orch = Orchestrator(ctx, {"a": FakeAdapter("a")})
    submitted = {orch.submit(_request(f"user{i}")).scan_id for i in range(30)}
    queue = JobQueue(ctx.db)

    def drain(n: int) -> list[ClaimedJob]:
        taken = []
        while (job := queue.claim(f"w{n}")) is not None:
            taken.append(job)
        return taken

    with ThreadPoolExecutor(max_workers=6) as pool:
        claims = [job for batch in pool.map(drain, range(6)) for job in batch]
    assert len(claims) == 30
    assert {job.scan_id for job in claims} == submitted


async def test_a_broken_job_does_not_stop_the_worker(ctx: AppContext) -> None:
    adapter = FakeAdapter("a")
    orch = Orchestrator(ctx, {"a": adapter})
    broken = orch.submit(_request("first"))
    good = orch.submit(_request("second"))
    with ctx.db.session() as s:  # an inconsistent row: the engine refuses to run it
        s.execute(update(Scan).where(Scan.id == broken.scan_id).values(status="completed"))
    worker = Worker(ctx, orch)
    await worker.run(once=True)
    assert worker.processed == 2
    failed = _job(ctx, broken.scan_id)
    assert failed.status == JobStatus.FAILED and "not pending" in (failed.error or "")
    assert _scan(ctx, good.scan_id).status == ScanStatus.COMPLETED
    with ctx.db.session() as s:
        assert len(s.scalars(select(ToolRun)).all()) == 1


async def test_worker_deletes_expired_scans(ctx: AppContext) -> None:
    orch = Orchestrator(ctx, {"a": FakeAdapter("a")})
    old = (await orch.scan(_request("old"))).scan_id
    with ctx.db.session() as s:
        s.execute(
            update(Scan).where(Scan.id == old).values(expires_at=utcnow() - timedelta(days=1))
        )
    await Worker(ctx, orch).run(once=True)
    with ctx.db.session() as s:
        assert s.get(Scan, old) is None


@pytest.fixture
def two_contexts(settings: Settings) -> Iterator[tuple[AppContext, AppContext]]:
    """Two processes' worth of contexts on one database (web and worker)."""
    first, second = AppContext.create(settings), AppContext.create(settings)
    yield first, second
    first.close()
    second.close()


async def test_web_and_worker_share_the_queue_through_the_database(
    two_contexts: tuple[AppContext, AppContext],
) -> None:
    web, worker_ctx = two_contexts
    consent.accept(web.db, web.operator)
    worker_ctx.settings.worker = FAST
    submitted = Orchestrator(web, {"a": FakeAdapter("a")}).submit(_request())
    await Worker(worker_ctx, Orchestrator(worker_ctx, {"a": FakeAdapter("a")})).run(once=True)
    assert _scan(web, submitted.scan_id).status == ScanStatus.COMPLETED
