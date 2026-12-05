"""ApiAdapter base: keys from the environment, not_configured routing, errors."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import ClassVar

import httpx
import pytest

from lynxgaze.adapters.api import ApiAdapter, ApiError
from lynxgaze.adapters.base import RunContext
from lynxgaze.classify import normalize
from lynxgaze.config import AdapterSettings, RateLimitSettings, SandboxSettings
from lynxgaze.context import AppContext
from lynxgaze.domain import (
    AdapterResult,
    HealthState,
    LegalBasis,
    RunStatus,
    ScanStatus,
    Seed,
    SeedType,
)
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.engine.ratelimit import HostRateLimiter
from lynxgaze.guardrails import consent
from lynxgaze.sandbox import Sandbox
from lynxgaze.storage.artifacts import ArtifactStore

KEY = "sk-test-fedcba9876543210"
ENV = "LYNX_SECRET_EXAMPLE_API_KEY"


class ExampleApi(ApiAdapter):
    name: ClassVar[str] = "exampleapi"
    description: ClassVar[str] = "test adapter"
    seed_types = frozenset({SeedType.USERNAME})
    methodology: ClassVar[str] = "test"
    required_secrets: ClassVar[tuple[str, ...]] = ("EXAMPLE_API_KEY",)

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        url = f"https://api.example.com/users/{seed.value}?key={self.secret()}"
        try:
            async with self.client() as client:
                response = await self.request(ctx, client, "GET", url)
            self.check_status(response, what="Example")
        except ApiError as exc:
            return self.error_result(exc, ctx)
        return AdapterResult(status=RunStatus.OK)


def _adapter(handler: Callable[[httpx.Request], httpx.Response] | None = None) -> ExampleApi:
    adapter = ExampleApi(AdapterSettings(), Sandbox(SandboxSettings()))
    if handler is not None:
        adapter.transport = httpx.MockTransport(handler)
    return adapter


def _ctx(tmp_path: Path) -> RunContext:
    return RunContext(
        sandbox=Sandbox(SandboxSettings()),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        workdir=tmp_path,
        timeout=30,
        rate_limiter=HostRateLimiter(RateLimitSettings(per_second=100, burst=10, hosts={})),
    )


async def test_missing_key_is_not_configured_and_left_out_of_scans(
    app_ctx: AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(ENV, raising=False)
    adapter = _adapter()
    health = await adapter.health()
    assert health.state is HealthState.NOT_CONFIGURED and ENV in (health.detail or "")
    assert adapter.missing_secrets() == ["EXAMPLE_API_KEY"]

    consent.accept(app_ctx.db, app_ctx.operator)
    orch = Orchestrator(app_ctx, {"exampleapi": adapter})
    seed = normalize("example_user", SeedType.USERNAME)
    outcome = await orch.scan(ScanRequest(seed, "api base test", LegalBasis.SELF_LOOKUP))
    assert outcome.status is ScanStatus.COMPLETED  # not degraded by an optional tool
    assert outcome.tools == [] and outcome.not_configured == ["exampleapi"]

    explicit = await orch.scan(
        ScanRequest(seed, "api base test", LegalBasis.SELF_LOOKUP, tools=("exampleapi",))
    )
    assert explicit.tools[0].status is RunStatus.SKIPPED
    assert explicit.not_configured == []


async def test_key_from_environment_makes_the_tool_healthy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(ENV, KEY)
    adapter = _adapter()
    assert adapter.missing_secrets() == []
    assert (await adapter.health()).state is HealthState.HEALTHY


@pytest.mark.parametrize(
    ("status", "retryable"), [(401, False), (403, False), (429, True), (500, True), (418, False)]
)
async def test_unusable_responses_fail_without_the_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int, retryable: bool
) -> None:
    monkeypatch.setenv(ENV, KEY)
    adapter = _adapter(lambda r: httpx.Response(status, headers={"Retry-After": "7"}))
    ctx = _ctx(tmp_path)
    result = await adapter.run(normalize("example_user", SeedType.USERNAME), ctx)
    assert result.status is RunStatus.FAILED and result.retryable is retryable
    assert f"HTTP {status}" in (result.error or "") and KEY not in (result.error or "")
    assert ctx.rate_limiter is not None
    paused = ctx.rate_limiter.bucket("api.example.com")._paused_until > 0
    assert paused is (status == 429)


async def test_network_errors_are_retryable_and_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV, KEY)

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}", request=request)

    result = await _adapter(boom).run(normalize("example_user", SeedType.USERNAME), _ctx(tmp_path))
    assert result.status is RunStatus.FAILED and result.retryable
    assert KEY not in (result.error or "") and "[REDACTED]" in (result.error or "")


async def test_redirects_are_not_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV, KEY)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        return httpx.Response(302, headers={"Location": "https://elsewhere.example.net/"})

    result = await _adapter(handler).run(
        normalize("example_user", SeedType.USERNAME), _ctx(tmp_path)
    )
    assert seen == ["api.example.com"]  # the key is never sent to another host
    assert result.status is RunStatus.FAILED
