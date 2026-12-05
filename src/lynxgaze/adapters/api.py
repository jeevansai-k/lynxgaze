"""Base class for adapters that call a commercial API with a key.

* The key comes from ``LYNX_SECRET_<NAME>`` only (``required_secrets``). Without
  it the adapter reports ``not_configured`` and the engine leaves it out of
  scans, so a missing optional key never degrades a scan.
* Every request goes through the shared per-host rate limiter and takes one unit
  from the adapter's daily request budget (``options.daily_request_limit``).
* ``429`` responses pause the host for ``Retry-After`` seconds.
* Error messages pass through secret redaction, because some APIs (Shodan) take
  the key as a URL parameter that HTTP libraries echo in exceptions.
"""

from __future__ import annotations

from typing import Any, ClassVar

import httpx

from lynxgaze.adapters.base import Adapter, RunContext
from lynxgaze.config import RateLimitSettings, get_secret
from lynxgaze.domain import AdapterResult, HealthReport, HealthState, RunStatus
from lynxgaze.engine.budget import BudgetExceededError
from lynxgaze.engine.ratelimit import HostRateLimiter
from lynxgaze.log import redact_text

#: Statuses where a later retry may succeed.
TRANSIENT_STATUSES = {429, 500, 502, 503, 504}


class ApiError(Exception):
    def __init__(self, message: str, *, retryable: bool = False, status: int | None = None) -> None:
        super().__init__(redact_text(message))
        self.retryable = retryable
        self.status = status


class ApiAdapter(Adapter):
    #: Version label shown by `lynx tools` (the API version used).
    api_version: ClassVar[str] = "v1"
    #: Tests inject a mock transport here.
    transport: httpx.AsyncBaseTransport | None = None

    def secret(self) -> str | None:
        return get_secret(self.required_secrets[0]) if self.required_secrets else None

    async def health(self) -> HealthReport:
        missing = self.missing_secrets()
        if missing:
            env = ", ".join(f"LYNX_SECRET_{m}" for m in missing)
            return HealthReport(
                adapter=self.name,
                state=HealthState.NOT_CONFIGURED,
                detail=f"optional; set {env} to use it",
            )
        return HealthReport(
            adapter=self.name, state=HealthState.HEALTHY, tool_version=self.api_version
        )

    def client(self, headers: dict[str, str] | None = None) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=self.transport,
            timeout=float(self.options.get("timeout", 30)),
            headers=headers or {},
            follow_redirects=False,
        )

    async def request(
        self,
        ctx: RunContext,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        """Rate-limited, budgeted request. Raises ApiError or BudgetExceededError."""
        limiter = ctx.rate_limiter or HostRateLimiter(RateLimitSettings())
        if ctx.budget is not None:
            limit = self.options.get("daily_request_limit")
            ctx.budget.take(self.name, int(limit) if limit is not None else None)
        await limiter.acquire(url)
        try:
            response = await client.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            raise ApiError(f"request failed: {type(exc).__name__}: {exc}", retryable=True) from exc
        if response.status_code == 429:
            retry_after = response.headers.get("retry-after", "")
            limiter.pause(url, float(retry_after) if retry_after.isdigit() else 60.0)
        return response

    @staticmethod
    def error_result(exc: Exception, ctx: RunContext) -> AdapterResult:
        if isinstance(exc, BudgetExceededError):
            return AdapterResult(
                status=RunStatus.SKIPPED, error=str(exc), artifacts=list(ctx.stored)
            )
        retryable = isinstance(exc, ApiError) and exc.retryable
        return AdapterResult(
            status=RunStatus.FAILED,
            error=redact_text(str(exc)),
            artifacts=list(ctx.stored),
            retryable=retryable,
        )

    @staticmethod
    def check_status(response: httpx.Response, *, what: str) -> None:
        """Raise ApiError for unusable responses (404 is handled by callers)."""
        status = response.status_code
        if status == 200:
            return
        if status in (401, 403):
            raise ApiError(
                f"{what}: the API key was rejected or the plan does not allow this (HTTP {status})",
                status=status,
            )
        raise ApiError(
            f"{what}: HTTP {status}", retryable=status in TRANSIENT_STATUSES, status=status
        )
