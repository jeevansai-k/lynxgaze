"""Daily request budgets for API adapters (api_usage table)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import pytest

from lynxgaze.context import AppContext
from lynxgaze.engine.budget import BudgetExceededError, RequestBudget


def test_daily_budget_stops_requests(app_ctx: AppContext) -> None:
    budget = RequestBudget(app_ctx.db)
    budget.take("virustotal", 2)
    budget.take("virustotal", 2)
    with pytest.raises(BudgetExceededError, match="daily request budget of 2"):
        budget.take("virustotal", 2)
    assert budget.used("virustotal") == 2
    budget.take("shodan", None)  # no limit configured
    assert budget.used("shodan") == 1
    with pytest.raises(BudgetExceededError):
        budget.take("censys", 0)
    assert budget.used("censys") == 0


def test_budget_resets_each_utc_day(app_ctx: AppContext) -> None:
    day1 = RequestBudget(app_ctx.db, now=datetime(2026, 1, 1, 23, 59, tzinfo=UTC))
    day2 = RequestBudget(app_ctx.db, now=datetime(2026, 1, 2, 0, 0, tzinfo=UTC))
    day1.take("tineye", 1)
    with pytest.raises(BudgetExceededError):
        day1.take("tineye", 1)
    day2.take("tineye", 1)
    assert day1.used("tineye") == 1 and day2.used("tineye") == 1


def test_concurrent_requests_never_exceed_the_budget(app_ctx: AppContext) -> None:
    budget = RequestBudget(app_ctx.db)

    def attempt(_: int) -> bool:
        try:
            budget.take("virustotal", 5)
        except BudgetExceededError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        granted = sum(pool.map(attempt, range(40)))
    assert granted == 5
    assert budget.used("virustotal") == 5
