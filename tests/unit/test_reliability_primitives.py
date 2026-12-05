"""Backoff, rate limiting and circuit-breaker state machine."""

from __future__ import annotations

from datetime import timedelta

import pytest

from lynxgaze.config import CircuitBreakerSettings, RateLimitSettings
from lynxgaze.context import AppContext
from lynxgaze.domain import RunStatus, utcnow
from lynxgaze.engine.breaker import BreakerState, CircuitBreaker
from lynxgaze.engine.ratelimit import HostRateLimiter, TokenBucket
from lynxgaze.engine.retry import backoff_delay


@pytest.mark.parametrize(
    ("attempt", "rand", "expected"),
    [(1, 0.0, 2.5), (1, 1.0, 5.0), (2, 0.0, 5.0), (3, 1.0, 20.0), (10, 1.0, 60.0)],
)
def test_backoff_grows_exponentially_with_jitter_and_cap(
    attempt: int, rand: float, expected: float
) -> None:
    assert backoff_delay(attempt, 5.0, rand=lambda: rand) == pytest.approx(expected)


def test_backoff_edge_cases() -> None:
    assert backoff_delay(3, 0.0) == 0.0
    with pytest.raises(ValueError):
        backoff_delay(0, 1.0)


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.t

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.t += seconds


async def test_token_bucket_allows_burst_then_spaces_requests() -> None:
    clock = FakeClock()
    bucket = TokenBucket(rate=2.0, burst=3, clock=clock, sleep=clock.sleep)
    waits = [await bucket.acquire() for _ in range(5)]
    assert waits[:3] == [0.0, 0.0, 0.0]
    assert waits[3] == pytest.approx(0.5)
    assert waits[4] == pytest.approx(0.5)


async def test_hosts_are_limited_independently_and_can_be_paused() -> None:
    clock = FakeClock()
    limiter = HostRateLimiter(
        RateLimitSettings(per_second=1.0, burst=1, hosts={"slow.example": 0.25}),
        clock=clock,
        sleep=clock.sleep,
    )
    assert await limiter.acquire("https://a.example/x") == 0.0
    assert await limiter.acquire("b.example") == 0.0  # other host, own bucket
    assert await limiter.acquire("https://A.example/y") == pytest.approx(1.0)
    await limiter.acquire("https://slow.example/")
    assert await limiter.acquire("slow.example") == pytest.approx(4.0)
    limiter.pause("https://b.example/", 30)  # e.g. Retry-After: 30
    assert await limiter.acquire("b.example") == pytest.approx(30.0)


def test_circuit_breaker_state_machine(app_ctx: AppContext) -> None:
    breaker = CircuitBreaker(
        app_ctx.db, CircuitBreakerSettings(failure_threshold=2, cooldown_minutes=10)
    )
    t0 = utcnow()
    assert breaker.status("x", t0).state is BreakerState.CLOSED
    breaker.record("x", RunStatus.FAILED, "boom", t0)
    assert breaker.status("x", t0).state is BreakerState.CLOSED
    breaker.record("x", RunStatus.TIMEOUT, "slow", t0)
    status = breaker.status("x", t0 + timedelta(minutes=1))
    assert status.state is BreakerState.OPEN and not status.allows_run
    assert status.last_error == "slow"
    # Cooldown over: one trial run allowed.
    assert breaker.status("x", t0 + timedelta(minutes=11)).state is BreakerState.HALF_OPEN
    # Trial fails: open again for a new cooldown.
    t1 = t0 + timedelta(minutes=11)
    breaker.record("x", RunStatus.FAILED, "still broken", t1)
    assert breaker.status("x", t1 + timedelta(minutes=5)).state is BreakerState.OPEN
    # Success closes and clears the counter.
    breaker.record("x", RunStatus.OK, None, t1 + timedelta(minutes=30))
    closed = breaker.status("x", t1 + timedelta(minutes=30))
    assert closed.state is BreakerState.CLOSED and closed.consecutive_failures == 0


def test_skips_and_unavailable_do_not_count(app_ctx: AppContext) -> None:
    breaker = CircuitBreaker(app_ctx.db, CircuitBreakerSettings(failure_threshold=1))
    breaker.record("x", RunStatus.SKIPPED, "not installed", utcnow())
    assert breaker.status("x", utcnow()).consecutive_failures == 0
    breaker.record("x", RunStatus.FAILED, "boom", utcnow())
    assert breaker.reset("x") == 1
    assert breaker.status("x", utcnow()).state is BreakerState.CLOSED
