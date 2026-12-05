"""Daily request budgets for paid or quota-limited APIs.

Each API adapter may set ``daily_request_limit`` in its options. Every request
first takes one unit from today's (UTC) budget, stored in the database so the
count holds across scans and processes. When the budget is used up the adapter
stops and reports it, instead of running into the vendor's quota or bill.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any, cast

from sqlalchemy import update
from sqlalchemy.exc import IntegrityError

from lynxgaze.domain import utcnow
from lynxgaze.storage.db import Database
from lynxgaze.storage.models import ApiUsage

if TYPE_CHECKING:
    from sqlalchemy.engine import CursorResult


class BudgetExceededError(RuntimeError):
    def __init__(self, adapter: str, limit: int) -> None:
        super().__init__(
            f"{adapter}: daily request budget of {limit} reached (resets at 00:00 UTC)"
        )
        self.adapter = adapter
        self.limit = limit


class RequestBudget:
    def __init__(self, db: Database, now: datetime | None = None) -> None:
        self.db = db
        self._now = now

    def _day(self) -> str:
        return (self._now or utcnow()).strftime("%Y-%m-%d")

    def take(self, adapter: str, limit: int | None) -> None:
        """Count one request; raise BudgetExceededError if today's limit is reached.

        The increment is one conditional UPDATE, so concurrent scans and
        processes cannot overshoot the limit.
        """
        day = self._day()
        for _ in range(3):
            try:
                with self.db.session() as session:
                    stmt = update(ApiUsage).where(ApiUsage.adapter == adapter, ApiUsage.day == day)
                    if limit is not None:
                        stmt = stmt.where(ApiUsage.requests < limit)
                    result = cast(
                        "CursorResult[Any]",
                        session.execute(stmt.values(requests=ApiUsage.requests + 1)),
                    )
                    if result.rowcount == 1:
                        return
                    exists = session.get(ApiUsage, (adapter, day)) is not None
                    if limit is not None and (exists or limit < 1):
                        raise BudgetExceededError(adapter, limit)
                    session.add(ApiUsage(adapter=adapter, day=day, requests=1))
                    return
            except IntegrityError:
                continue  # another writer created today's row first; retry
        raise RuntimeError("could not record API usage")

    def used(self, adapter: str) -> int:
        with self.db.session() as session:
            row = session.get(ApiUsage, (adapter, self._day()))
            return row.requests if row else 0
