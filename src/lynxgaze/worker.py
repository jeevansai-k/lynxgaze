"""Background worker: runs the scans the web app queues.

One worker process runs up to ``worker.concurrency`` scans at a time. It sends
a heartbeat for each running job and stops a job when its operator cancels it.
Every minute it fails jobs whose worker died, and every
``worker.purge_interval_minutes`` it deletes expired scans (retention).

On SIGTERM it stops claiming jobs, gives running scans
``worker.shutdown_grace_seconds`` to finish, then cancels them; the sandbox
kills their tool processes as the cancellation unwinds.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import time
from collections.abc import Callable
from datetime import timedelta

from lynxgaze.context import AppContext
from lynxgaze.domain import JobStatus, ScanStatus, utcnow
from lynxgaze.engine.orchestrator import Orchestrator
from lynxgaze.engine.queue import ClaimedJob, JobQueue
from lynxgaze.log import get_logger, redact_text
from lynxgaze.storage import retention

log = get_logger(__name__)

#: Seconds between checks for jobs whose worker died.
RECOVERY_INTERVAL = 60.0


def default_worker_name() -> str:
    return f"{socket.gethostname()}:{os.getpid()}"


class Worker:
    def __init__(
        self,
        app: AppContext,
        orchestrator: Orchestrator | None = None,
        *,
        name: str | None = None,
    ) -> None:
        self.app = app
        self.settings = app.settings.worker
        self.orchestrator = orchestrator or Orchestrator(app)
        self.queue = JobQueue(app.db)
        self.name = name or default_worker_name()
        self.processed = 0
        self._tasks: set[asyncio.Task[None]] = set()
        self._cancelled_by_operator: set[str] = set()
        #: Called after each job (tests use it to observe progress).
        self.on_job_done: Callable[[ClaimedJob, JobStatus], None] | None = None

    # -- main loop ----------------------------------------------------------------

    async def run(self, stop: asyncio.Event | None = None, *, once: bool = False) -> None:
        """Process jobs until ``stop`` is set, or (``once``) until the queue is empty."""
        stop = stop or asyncio.Event()
        log.info("worker.start", worker=self.name, concurrency=self.settings.concurrency)
        next_recovery = next_purge = 0.0
        try:
            while not stop.is_set():
                now = time.monotonic()
                if now >= next_recovery:
                    await asyncio.to_thread(self._recover)
                    next_recovery = now + RECOVERY_INTERVAL
                if now >= next_purge:
                    await asyncio.to_thread(self._purge)
                    next_purge = now + self.settings.purge_interval_minutes * 60
                claimed = await self._fill()
                if once and not claimed and not self._tasks:
                    break
                await self._wait(stop)
        finally:
            await self._drain()
            log.info("worker.stop", worker=self.name, processed=self.processed)

    async def _fill(self) -> bool:
        claimed = False
        while len(self._tasks) < self.settings.concurrency:
            job = await asyncio.to_thread(self.queue.claim, self.name)
            if job is None:
                break
            claimed = True
            task = asyncio.create_task(self._process(job), name=f"job-{job.id}")
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        return claimed

    async def _wait(self, stop: asyncio.Event) -> None:
        """Sleep for one poll interval, waking early on stop or a finished job."""
        stopper = asyncio.create_task(stop.wait())
        try:
            await asyncio.wait(
                {stopper, *self._tasks},
                timeout=self.settings.poll_seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            stopper.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await stopper

    async def _drain(self) -> None:
        if not self._tasks:
            return
        grace = self.settings.shutdown_grace_seconds
        log.info("worker.draining", running=len(self._tasks), grace_seconds=grace)
        _, pending = await asyncio.wait(set(self._tasks), timeout=grace)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.wait(pending)

    # -- one job ------------------------------------------------------------------

    async def _process(self, job: ClaimedJob) -> None:
        task = asyncio.current_task()
        if task is None:  # always set inside a task; keeps the type checker honest
            raise RuntimeError("_process must run in a task")
        beat = asyncio.create_task(self._heartbeat(job, task))
        status, error = JobStatus.FAILED, None
        try:
            outcome = await self.orchestrator.run_queued(job.scan_id)
            status = (
                JobStatus.CANCELLED if outcome.status is ScanStatus.CANCELLED else JobStatus.DONE
            )
        except asyncio.CancelledError:
            status = JobStatus.CANCELLED
            error = (
                "cancelled by the operator"
                if job.id in self._cancelled_by_operator
                else f"worker {self.name} stopped"
            )
        except Exception as exc:  # a bad job must not stop the worker
            error = redact_text(f"{type(exc).__name__}: {exc}")[:2000]
            log.exception("worker.job_failed", job_id=job.id, scan_id=job.scan_id)
        finally:
            beat.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await beat
            await asyncio.to_thread(self.queue.finish, job.id, status, error=error)
            self._cancelled_by_operator.discard(job.id)
            self.processed += 1
            log.info("worker.job_done", job_id=job.id, scan_id=job.scan_id, status=str(status))
            if self.on_job_done is not None:
                self.on_job_done(job, status)

    async def _heartbeat(self, job: ClaimedJob, task: asyncio.Task[None]) -> None:
        while True:
            cancel = await asyncio.to_thread(self.queue.heartbeat, job.id)
            if cancel:
                self._cancelled_by_operator.add(job.id)
                task.cancel()
                return
            await asyncio.sleep(self.settings.heartbeat_seconds)

    # -- maintenance --------------------------------------------------------------

    def _recover(self) -> None:
        lost = self.queue.recover_stale(
            stale_after=timedelta(seconds=self.settings.stale_after_seconds),
            actor=f"worker:{self.name}",
        )
        if lost:
            log.warning("worker.recovered_lost_jobs", scans=lost)

    def _purge(self) -> None:
        if not self.app.settings.retention_auto_purge:
            return
        result = retention.purge_expired(
            self.app.db,
            self.app.artifacts,
            self.app.settings.reports_dir,
            now=utcnow(),
            actor=f"worker:{self.name}",
        )
        if result.scans:
            log.info("worker.retention_purge", scans=result.scans)
