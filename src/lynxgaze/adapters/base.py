"""The adapter contract. One adapter wraps one upstream tool or data source.

An adapter never raises for "normal" tool failures: it returns an
:class:`AdapterResult` with status FAILED/TIMEOUT/PARTIAL and keeps whatever raw
output it got. The engine still wraps every call in its own error boundary, so a
bug in one adapter can never fail a scan.
"""

from __future__ import annotations

import re
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

from lynxgaze.config import AdapterSettings, get_secret
from lynxgaze.domain import (
    AdapterResult,
    HealthReport,
    HealthState,
    RawArtifact,
    RunStatus,
    Seed,
    SeedType,
)
from lynxgaze.engine.budget import RequestBudget
from lynxgaze.engine.ratelimit import HostRateLimiter
from lynxgaze.guardrails.sensitive import SensitivePolicy
from lynxgaze.log import redact_text
from lynxgaze.sandbox import ProcessResult, Sandbox
from lynxgaze.storage.artifacts import ArtifactStore

_VERSION_RE = re.compile(r"v?(\d+\.\d+(?:\.\d+)?(?:[\w.+-]*)?)")


@dataclass
class RunContext:
    """Everything an adapter needs for one run."""

    sandbox: Sandbox
    artifacts: ArtifactStore
    workdir: Path
    timeout: float
    options: dict[str, Any] = field(default_factory=dict)
    policy: SensitivePolicy = field(default_factory=SensitivePolicy)
    #: Shared per-host limiter for adapters that send HTTP requests themselves.
    rate_limiter: HostRateLimiter | None = None
    #: Daily request budgets for paid or quota-limited APIs.
    budget: RequestBudget | None = None
    stored: list[RawArtifact] = field(default_factory=list)
    #: Output lines dropped because they named a withheld (sensitive) platform.
    withheld_lines: int = 0

    def store(self, data: bytes, name: str, media_type: str = "text/plain") -> RawArtifact:
        artifact = self.artifacts.put(data, name, media_type)
        self.stored.append(artifact)
        return artifact

    def store_process_output(self, proc: ProcessResult) -> None:
        """Store stdout and stderr, minus lines that name a withheld platform."""
        for data, name in ((proc.stdout, "stdout"), (proc.stderr, "stderr")):
            text, dropped = self.policy.filter_lines(data.decode("utf-8", errors="replace"))
            self.withheld_lines += dropped
            self.store(text.encode("utf-8") if dropped else data, name, "text/plain")


class Adapter(ABC):
    #: Unique, stable adapter name (used in config, cache keys and reports).
    name: ClassVar[str]
    description: ClassVar[str] = ""
    seed_types: ClassVar[frozenset[SeedType]] = frozenset()
    #: Tools sharing a methodology are not fully independent evidence.
    methodology: ClassVar[str] = "generic"
    #: Upstream version Lynx Gaze is tested with (matches tools/<name>.in).
    pinned_version: ClassVar[str | None] = None
    #: Names of LYNX_SECRET_* variables the adapter needs (none for M1 tools).
    required_secrets: ClassVar[tuple[str, ...]] = ()

    def __init__(self, settings: AdapterSettings, sandbox: Sandbox) -> None:
        self.settings = settings
        self.sandbox = sandbox

    @property
    def options(self) -> dict[str, Any]:
        return dict(self.settings.options)

    def can_handle(self, seed_type: SeedType) -> bool:
        return seed_type in self.seed_types

    def missing_secrets(self) -> list[str]:
        """Names of required ``LYNX_SECRET_*`` values that are not set."""
        return [name for name in self.required_secrets if get_secret(name) is None]

    def cache_options(self) -> dict[str, Any]:
        """Options that change the output; part of the cache key."""
        return self.options

    @abstractmethod
    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult: ...

    @abstractmethod
    async def health(self) -> HealthReport: ...


class SubprocessAdapter(Adapter):
    """Base for adapters that run a command-line tool through the sandbox."""

    binary_name: ClassVar[str]
    version_args: ClassVar[tuple[str, ...]] = ("--version",)
    version_timeout: ClassVar[float] = 30.0

    def binary(self) -> str | None:
        return self.sandbox.resolve_binary(self.settings.binary or self.binary_name)

    @staticmethod
    def parse_version(output: str) -> str | None:
        match = _VERSION_RE.search(output)
        return match.group(1) if match else None

    async def health(self) -> HealthReport:
        binary = self.binary()
        if binary is None:
            return HealthReport(
                adapter=self.name,
                state=HealthState.UNAVAILABLE,
                detail=f"{self.binary_name!r} not found in tool dirs or PATH",
            )
        with tempfile.TemporaryDirectory(prefix=f"lynx-health-{self.name}-") as tmp:
            proc = await self.sandbox.run(
                [binary, *self.version_args], workdir=Path(tmp), timeout=self.version_timeout
            )
        text = (proc.stdout + b"\n" + proc.stderr).decode("utf-8", errors="replace")
        version = self.parse_version(text)
        if proc.exit_code != 0 or version is None:
            return HealthReport(
                adapter=self.name,
                state=HealthState.DEGRADED,
                tool_version=version,
                detail=f"version check failed (exit {proc.exit_code}): {proc.stderr_tail(300)}",
            )
        return HealthReport(adapter=self.name, state=HealthState.HEALTHY, tool_version=version)

    @staticmethod
    def failed(
        proc: ProcessResult | None,
        error: str,
        ctx: RunContext,
        status: RunStatus | None = None,
        *,
        retryable: bool = False,
    ) -> AdapterResult:
        if proc is not None and status is None:
            status = RunStatus.TIMEOUT if proc.timed_out else RunStatus.FAILED
        final = status or RunStatus.FAILED
        return AdapterResult(
            status=final,
            error=redact_text(error),
            artifacts=list(ctx.stored),
            command=redact_command(proc.argv) if proc else [],
            exit_code=proc.exit_code if proc else None,
            retryable=retryable and final is RunStatus.FAILED,
        )


def redact_command(argv: list[str]) -> list[str]:
    """Command line as stored in reports: secrets removed, sandbox prefix dropped."""
    return [redact_text(a) for a in argv]
