"""The scan queue: jobs recorded by the web app, run by workers.

A job is claimed with ``SELECT ... FOR UPDATE SKIP LOCKED`` (PostgreSQL), so
several workers never wait on, or take, the same row, followed by an update
that only succeeds while the job is still queued. SQLite ignores ``FOR
UPDATE``; the conditional update alone keeps a job from running twice there.

Running jobs send heartbeats. A job whose worker stopped sending them (killed,
or its machine restarted) is marked failed by the next worker that looks, so
no scan stays "running" forever.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select, update

from lynxgaze.domain import JobStatus, ScanStatus, utcnow
from lynxgaze.guardrails.audit import append_event
from lynxgaze.storage.db import Database
from lynxgaze.storage.models import Job, Scan


@dataclass(frozen=True)
class ClaimedJob:
    id: str
    scan_id: str
    attempts: int


class JobQueue:
    def __init__(self, db: Database) -> None:
        self.db = db

    def claim(self, worker: str, now: datetime | None = None) -> ClaimedJob | None:
        """Take the oldest queued job, or return None when there is none."""
        now = now or utcnow()
        with self.db.session() as session:
            candidate = session.scalars(
                select(Job)
                .where(Job.status == JobStatus.QUEUED)
                .order_by(Job.created_at, Job.id)
                .limit(1)
                .with_for_update(skip_locked=True)
            ).first()
            if candidate is None:
                return None
            result = session.execute(
                update(Job)
                .where(Job.id == candidate.id, Job.status == JobStatus.QUEUED)
                .values(
                    status=JobStatus.RUNNING,
                    worker=worker,
                    attempts=Job.attempts + 1,
                    claimed_at=now,
                    heartbeat_at=now,
                )
                .execution_options(synchronize_session=False)
            )
            if getattr(result, "rowcount", 0) != 1:
                return None  # another worker took it first (SQLite)
            return ClaimedJob(candidate.id, candidate.scan_id, candidate.attempts + 1)

    def heartbeat(self, job_id: str, now: datetime | None = None) -> bool:
        """Record that the job is alive. Returns True if a cancel was requested."""
        with self.db.session() as session:
            session.execute(
                update(Job)
                .where(Job.id == job_id, Job.status == JobStatus.RUNNING)
                .values(heartbeat_at=now or utcnow())
                .execution_options(synchronize_session=False)
            )
            return bool(
                session.scalar(select(Job.cancel_requested).where(Job.id == job_id)) or False
            )

    def finish(
        self,
        job_id: str,
        status: JobStatus,
        *,
        error: str | None = None,
        now: datetime | None = None,
    ) -> None:
        """Close the job. A scan the engine left pending or running is closed too."""
        now = now or utcnow()
        with self.db.session() as session:
            job = session.get(Job, job_id)
            if job is None:
                return
            job.status = status
            job.error = error
            job.finished_at = now
            if status in (JobStatus.FAILED, JobStatus.CANCELLED):
                session.execute(
                    update(Scan)
                    .where(
                        Scan.id == job.scan_id,
                        Scan.status.in_([str(ScanStatus.PENDING), str(ScanStatus.RUNNING)]),
                    )
                    .values(
                        status=str(
                            ScanStatus.CANCELLED
                            if status is JobStatus.CANCELLED
                            else ScanStatus.FAILED
                        ),
                        finished_at=now,
                    )
                    .execution_options(synchronize_session=False)
                )

    def cancel(self, scan_id: str, *, actor: str, now: datetime | None = None) -> str:
        """Cancel a scan's job.

        A queued job is cancelled at once and never runs. A running job is
        flagged; its worker sees the flag on the next heartbeat and stops it.
        Returns ``cancelled``, ``requested`` or ``not_active``.
        """
        now = now or utcnow()
        with self.db.session() as session:
            queued = session.execute(
                update(Job)
                .where(Job.scan_id == scan_id, Job.status == JobStatus.QUEUED)
                .values(status=JobStatus.CANCELLED, finished_at=now, error="cancelled before start")
                .execution_options(synchronize_session=False)
            )
            if getattr(queued, "rowcount", 0) == 1:
                session.execute(
                    update(Scan)
                    .where(Scan.id == scan_id)
                    .values(status=str(ScanStatus.CANCELLED), finished_at=now)
                    .execution_options(synchronize_session=False)
                )
                outcome = "cancelled"
            else:
                running = session.execute(
                    update(Job)
                    .where(Job.scan_id == scan_id, Job.status == JobStatus.RUNNING)
                    .values(cancel_requested=True)
                    .execution_options(synchronize_session=False)
                )
                outcome = "requested" if getattr(running, "rowcount", 0) == 1 else "not_active"
            if outcome != "not_active":
                append_event(
                    session,
                    actor=actor,
                    action="scan.cancel",
                    target=scan_id,
                    subject_ref=scan_id,
                    details={"result": outcome},
                )
        return outcome

    def recover_stale(
        self, *, stale_after: timedelta, actor: str, now: datetime | None = None
    ) -> list[str]:
        """Fail running jobs whose worker stopped sending heartbeats. Returns scan ids."""
        now = now or utcnow()
        with self.db.session() as session:
            stale = list(
                session.scalars(
                    select(Job)
                    .where(Job.status == JobStatus.RUNNING, Job.heartbeat_at < now - stale_after)
                    .with_for_update(skip_locked=True)
                )
            )
            for job in stale:
                job.status = JobStatus.FAILED
                job.error = f"worker {job.worker} stopped sending heartbeats"
                job.finished_at = now
                scan = session.get(Scan, job.scan_id)
                if scan is not None and scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
                    scan.status = str(ScanStatus.FAILED)
                    scan.finished_at = now
                append_event(
                    session,
                    actor=actor,
                    action="scan.lost",
                    target=job.scan_id,
                    subject_ref=job.scan_id,
                    details={"worker": job.worker, "attempts": job.attempts},
                )
            return [job.scan_id for job in stale]

    def counts(self) -> dict[str, int]:
        with self.db.session() as session:
            rows = session.execute(select(Job.status, func.count()).group_by(Job.status)).all()
        return {str(status): int(n) for status, n in rows}
