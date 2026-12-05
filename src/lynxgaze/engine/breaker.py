"""Circuit breaker: stop running a tool that keeps failing, then retry it later.

States, stored per adapter in the database so they hold across scans:

* closed: the tool runs normally.
* open: after ``failure_threshold`` consecutive failed runs, the tool is skipped
  until ``opened_until`` (now + cooldown). Scans still complete, as degraded.
* half-open: once the cooldown has passed, the next scan runs the tool once. A
  success closes the circuit; a failure opens it again for another cooldown.

Only real failures count (``failed``, ``timeout``). Successes, partial results,
cache hits and "not installed" do not open the circuit.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from sqlalchemy import delete, select

from lynxgaze.config import CircuitBreakerSettings
from lynxgaze.domain import RunStatus
from lynxgaze.storage.db import Database
from lynxgaze.storage.models import AdapterState

_FAILURES = {RunStatus.FAILED, RunStatus.TIMEOUT}
_SUCCESSES = {RunStatus.OK, RunStatus.PARTIAL}


class BreakerState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True)
class BreakerStatus:
    adapter: str
    state: BreakerState
    consecutive_failures: int
    opened_until: datetime | None
    last_error: str | None

    @property
    def allows_run(self) -> bool:
        return self.state is not BreakerState.OPEN


class CircuitBreaker:
    def __init__(self, db: Database, settings: CircuitBreakerSettings) -> None:
        self.db = db
        self.settings = settings

    @staticmethod
    def _status(adapter: str, row: AdapterState | None, now: datetime) -> BreakerStatus:
        if row is None:
            return BreakerStatus(adapter, BreakerState.CLOSED, 0, None, None)
        if row.opened_until is None:
            state = BreakerState.CLOSED
        elif now < row.opened_until:
            state = BreakerState.OPEN
        else:
            state = BreakerState.HALF_OPEN
        return BreakerStatus(
            adapter, state, row.consecutive_failures, row.opened_until, row.last_error
        )

    def status(self, adapter: str, now: datetime) -> BreakerStatus:
        with self.db.session() as session:
            return self._status(adapter, session.get(AdapterState, adapter), now)

    def all(self, now: datetime) -> list[BreakerStatus]:
        with self.db.session() as session:
            rows = session.scalars(select(AdapterState).order_by(AdapterState.adapter)).all()
            return [self._status(r.adapter, r, now) for r in rows]

    def record(self, adapter: str, status: RunStatus, error: str | None, now: datetime) -> None:
        if status not in _FAILURES and status not in _SUCCESSES:
            return
        with self.db.session() as session:
            row = session.get(AdapterState, adapter)
            if row is None:
                row = AdapterState(adapter=adapter, consecutive_failures=0)
                session.add(row)
            row.last_status = str(status)
            row.updated_at = now
            if status in _SUCCESSES:
                row.consecutive_failures = 0
                row.opened_until = None
                row.last_error = None
                row.last_success_at = now
                return
            row.consecutive_failures = (row.consecutive_failures or 0) + 1
            row.last_error = (error or "")[:2000] or None
            row.last_failure_at = now
            if row.consecutive_failures >= self.settings.failure_threshold:
                row.opened_until = now + timedelta(minutes=self.settings.cooldown_minutes)

    def reset(self, adapter: str | None = None) -> int:
        with self.db.session() as session:
            query = delete(AdapterState)
            if adapter is not None:
                query = query.where(AdapterState.adapter == adapter)
            result = session.execute(query)
            return getattr(result, "rowcount", 0) or 0
