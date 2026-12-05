"""Per-host rate limiting for adapters that send HTTP requests themselves.

Each host gets a token bucket: up to ``burst`` requests at once, refilled at
``rate`` requests per second. ``pause(host, seconds)`` honours a server's
``Retry-After`` (or a 429) by holding every request to that host until then.

Subprocess tools such as Sherlock and Maigret make their own requests; for them
Lynx Gaze limits concurrency instead (``max_concurrent_runs``, ``max_connections``).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from lynxgaze.config import RateLimitSettings


class TokenBucket:
    def __init__(
        self,
        rate: float,
        burst: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if rate <= 0 or burst < 1:
            raise ValueError("rate must be > 0 and burst >= 1")
        self.rate = rate
        self.burst = burst
        self._clock = clock
        self._sleep = sleep
        self._tokens = float(burst)
        self._updated = clock()
        self._paused_until = 0.0
        self._lock = asyncio.Lock()

    def _refill(self, now: float) -> None:
        self._tokens = min(self.burst, self._tokens + (now - self._updated) * self.rate)
        self._updated = now

    def pause_until(self, when: float) -> None:
        self._paused_until = max(self._paused_until, when)

    async def acquire(self) -> float:
        """Wait for a token. Returns the seconds spent waiting."""
        waited = 0.0
        async with self._lock:
            while True:
                now = self._clock()
                if now < self._paused_until:
                    delay = self._paused_until - now
                else:
                    self._refill(now)
                    if self._tokens >= 1:
                        self._tokens -= 1
                        return waited
                    delay = (1 - self._tokens) / self.rate
                await self._sleep(delay)
                waited += delay


class HostRateLimiter:
    def __init__(
        self,
        settings: RateLimitSettings,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.settings = settings
        self._clock = clock
        self._sleep = sleep
        self._buckets: dict[str, TokenBucket] = {}

    @staticmethod
    def host_of(url_or_host: str) -> str:
        host = urlsplit(url_or_host).hostname if "://" in url_or_host else url_or_host
        return (host or "").lower().rstrip(".")

    def bucket(self, url_or_host: str) -> TokenBucket:
        host = self.host_of(url_or_host)
        if host not in self._buckets:
            rate = self.settings.hosts.get(host, self.settings.per_second)
            self._buckets[host] = TokenBucket(
                rate, self.settings.burst, clock=self._clock, sleep=self._sleep
            )
        return self._buckets[host]

    async def acquire(self, url_or_host: str) -> float:
        return await self.bucket(url_or_host).acquire()

    def pause(self, url_or_host: str, seconds: float) -> None:
        """Hold all requests to this host for ``seconds`` (e.g. from Retry-After)."""
        self.bucket(url_or_host).pause_until(self._clock() + max(0.0, seconds))
