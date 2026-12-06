"""Scan orchestration: policy, routing, parallel runs, caching, correlation.

A scan never fails because a tool failed. Each adapter call runs inside its own
error boundary and time limit; the scan finishes ``completed`` when every
applicable tool succeeded, or ``completed_degraded`` when any tool failed, timed
out, returned partial output, was unavailable, or was skipped by its circuit
breaker.

Per tool run: health check -> cache -> circuit breaker -> run (retried with
backoff when the failure is marked transient) -> record outcome in the breaker.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import shutil
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

from sqlalchemy import select

from lynxgaze.adapters.base import Adapter, RunContext
from lynxgaze.adapters.registry import load_adapters
from lynxgaze.context import AppContext
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    FindingKind,
    HealthReport,
    HealthState,
    JobStatus,
    LegalBasis,
    Polarity,
    RunStatus,
    ScanStatus,
    Seed,
    SeedType,
    utcnow,
)
from lynxgaze.engine import pivot
from lynxgaze.engine.breaker import CircuitBreaker
from lynxgaze.engine.budget import RequestBudget
from lynxgaze.engine.correlate import EntityRef, FindingRecord, correlate
from lynxgaze.engine.normalize import image_key, username_key
from lynxgaze.engine.ratelimit import HostRateLimiter
from lynxgaze.engine.retry import backoff_delay
from lynxgaze.guardrails import consent, policy
from lynxgaze.guardrails.audit import append_event
from lynxgaze.guardrails.sensitive import SensitivePolicy
from lynxgaze.guardrails.terms import TERMS_VERSION
from lynxgaze.log import get_logger
from lynxgaze.sandbox import Sandbox
from lynxgaze.storage import repo
from lynxgaze.storage.models import Assessment, FindingRow, Job, RelationshipRow, Scan

log = get_logger(__name__)

#: Extra time allowed beyond an adapter's own timeout before the engine gives up.
ENGINE_TIMEOUT_MARGIN = 15.0
_DEGRADED_STATUSES = {RunStatus.FAILED, RunStatus.TIMEOUT, RunStatus.PARTIAL, RunStatus.SKIPPED}
_CACHEABLE_STATUSES = {RunStatus.OK}


@dataclass(frozen=True)
class ScanRequest:
    seed: Seed
    purpose: str
    legal_basis: LegalBasis
    tools: tuple[str, ...] = ()
    use_cache: bool = True
    #: Who asks (a web user); defaults to the context's operator (the CLI user).
    operator: str | None = None
    #: Follow up on in-scope infrastructure found by this scan (depth 1).
    pivot: bool = False
    parent_scan_id: str | None = None


def _job_options(request: ScanRequest) -> dict[str, object]:
    return {"tools": list(request.tools), "use_cache": request.use_cache, "pivot": request.pivot}


@dataclass
class ToolOutcome:
    adapter: str
    status: RunStatus
    findings: int
    error: str | None = None
    cache_hit: bool = False


@dataclass
class ScanOutcome:
    scan_id: str
    status: ScanStatus
    refused_reason: str | None = None
    warnings: list[str] = field(default_factory=list)
    tools: list[ToolOutcome] = field(default_factory=list)
    #: Optional API tools left out because no key is configured.
    not_configured: list[str] = field(default_factory=list)
    #: Follow-up scans of in-scope infrastructure (run, or queued by the worker).
    children: list[str] = field(default_factory=list)


def seed_entity_ref(seed: Seed) -> EntityRef:
    if seed.type is SeedType.USERNAME:
        return EntityRef(EntityType.USERNAME, username_key(seed.value), seed.value)
    if seed.type is SeedType.IMAGE:
        path = Path(seed.value)
        return EntityRef(EntityType.IMAGE, image_key(path), path.name)
    mapping = {
        SeedType.EMAIL: EntityType.EMAIL,
        SeedType.PHONE: EntityType.PHONE,
        SeedType.DOMAIN: EntityType.DOMAIN,
        SeedType.IP: EntityType.IP,
        SeedType.URL: EntityType.URL,
        SeedType.IMAGE: EntityType.IMAGE,
        SeedType.NAME: EntityType.PERSON_NAME,
    }
    return EntityRef(mapping[seed.type], seed.value, seed.value)


class Orchestrator:
    def __init__(self, app: AppContext, adapters: dict[str, Adapter] | None = None) -> None:
        self.app = app
        self.sandbox = Sandbox(app.settings.sandbox)
        self.adapters = (
            adapters if adapters is not None else load_adapters(app.settings, self.sandbox)
        )
        self.engine_timeout_margin = ENGINE_TIMEOUT_MARGIN
        self.breaker = CircuitBreaker(app.db, app.settings.circuit_breaker)
        self.sensitive = SensitivePolicy(app.settings.withheld_platforms)
        self.rate_limiter = HostRateLimiter(app.settings.rate_limit)
        self.budget = RequestBudget(app.db)
        # One limit per tool for the whole process, shared by concurrent scans.
        self._slots = {
            name: asyncio.Semaphore(a.settings.max_concurrent_runs)
            for name, a in self.adapters.items()
        }
        # Injectable for tests.
        self.now: Callable[[], datetime] = utcnow
        self.sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
        self.rand: Callable[[], float] = random.random

    # -- routing -----------------------------------------------------------------

    def route(self, seed_type: SeedType, tools: tuple[str, ...] = ()) -> list[Adapter]:
        unknown = set(tools) - set(self.adapters)
        if unknown:
            raise ValueError(f"unknown tool(s): {', '.join(sorted(unknown))}")
        selected = []
        for name, adapter in self.adapters.items():
            if tools and name not in tools:
                continue
            if not adapter.settings.enabled or not adapter.can_handle(seed_type):
                continue
            if not tools and adapter.missing_secrets():
                continue  # optional API tool without a key: not part of the scan
            selected.append(adapter)
        return selected

    def not_configured(self, seed_type: SeedType) -> list[str]:
        """Enabled tools for this seed type that are skipped for lack of an API key."""
        return [
            name
            for name, a in self.adapters.items()
            if a.settings.enabled and a.can_handle(seed_type) and a.missing_secrets()
        ]

    async def health(self) -> list[HealthReport]:
        reports = []
        for name, adapter in self.adapters.items():
            if not adapter.settings.enabled:
                reports.append(HealthReport(adapter=name, state=HealthState.DISABLED))
                continue
            reports.append(await self._safe_health(adapter))
        return reports

    @staticmethod
    async def _safe_health(adapter: Adapter) -> HealthReport:
        try:
            return await asyncio.wait_for(adapter.health(), timeout=60)
        except Exception as exc:  # noqa: BLE001 - health must never raise
            return HealthReport(
                adapter=adapter.name,
                state=HealthState.DEGRADED,
                detail=f"health check error: {type(exc).__name__}: {exc}",
            )

    # -- scan --------------------------------------------------------------------

    def _operator(self, request: ScanRequest) -> str:
        return request.operator or self.app.operator

    def _open(
        self, request: ScanRequest, *, queued: bool
    ) -> tuple[str, policy.PolicyDecision, list[Adapter]]:
        """Check consent and policy, record the scan and its first audit event."""
        app = self.app
        seed = request.seed
        operator = self._operator(request)
        consent.require(app.db, operator)
        now = utcnow()
        decision = policy.evaluate(
            seed,
            purpose=request.purpose,
            legal_basis=request.legal_basis,
            settings=app.settings.scope,
            today=date.today(),
        )
        adapters = self.route(seed.type, request.tools)
        if not decision.allowed:
            status, action = ScanStatus.REFUSED, "scan.refused"
        elif queued:
            status, action = ScanStatus.PENDING, "scan.queued"
        else:
            status, action = ScanStatus.RUNNING, "scan.start"

        with app.db.session() as session:
            scan = Scan(
                seed_raw=seed.raw,
                seed_type=str(seed.type),
                seed_value=seed.value,
                status=str(status),
                operator=operator,
                purpose=request.purpose.strip(),
                legal_basis=str(request.legal_basis),
                scope_name=decision.scope_name,
                consent_version=TERMS_VERSION,
                refusal_reason=decision.reason,
                parent_scan_id=request.parent_scan_id,
                created_at=now,
                expires_at=now + timedelta(days=app.settings.retention_days),
                finished_at=None if decision.allowed else now,
            )
            session.add(scan)
            session.flush()
            scan_id = scan.id
            if queued and decision.allowed:
                session.add(
                    Job(scan_id=scan_id, status=JobStatus.QUEUED, options=_job_options(request))
                )
            append_event(
                session,
                actor=operator,
                action=action,
                target=scan_id,
                subject_ref=scan_id,
                details={
                    "seed_type": str(seed.type),
                    "legal_basis": str(request.legal_basis),
                    "scope": decision.scope_name,
                    "reason": decision.reason,
                    "tools": [a.name for a in adapters],
                    "parent": request.parent_scan_id,
                },
                # Personal data: erased from the log when the scan's retention ends.
                sensitive={
                    "seed": seed.value,
                    "purpose": request.purpose.strip(),
                    "warning": decision.warning,
                },
            )
        return scan_id, decision, adapters

    async def scan(self, request: ScanRequest) -> ScanOutcome:
        """Record a scan and run it now, in this process (the CLI).

        With ``pivot``, the follow-up scans run here too, one after another.
        """
        pivot.check_request(request.seed.type, request.pivot)
        scan_id, decision, adapters = self._open(request, queued=False)
        if not decision.allowed:
            return ScanOutcome(scan_id, ScanStatus.REFUSED, refused_reason=decision.reason)
        outcome = await self._run_scan(scan_id, request, decision, adapters)
        for child in self._follow_ups(scan_id, request, outcome):
            outcome.children.append((await self.scan(child)).scan_id)
        return outcome

    def submit(self, request: ScanRequest) -> ScanOutcome:
        """Record a scan for the worker. Returns ``pending``, or ``refused`` at once."""
        pivot.check_request(request.seed.type, request.pivot)
        scan_id, decision, _ = self._open(request, queued=True)
        if not decision.allowed:
            return ScanOutcome(scan_id, ScanStatus.REFUSED, refused_reason=decision.reason)
        outcome = ScanOutcome(scan_id, ScanStatus.PENDING)
        if decision.warning:
            outcome.warnings.append(decision.warning)
        return outcome

    async def run_queued(self, scan_id: str) -> ScanOutcome:
        """Run a scan recorded by :meth:`submit` (called by the worker).

        Consent and policy are checked again: a scope can expire, or the terms
        change, while the scan waits in the queue.
        """
        app = self.app
        with app.db.session() as session:
            stored = session.get(Scan, scan_id)
            if stored is None:
                raise LookupError(f"scan not found: {scan_id}")
            if stored.status != ScanStatus.PENDING:
                raise ValueError(f"scan {scan_id} is {stored.status}, not pending")
            job = session.scalars(select(Job).where(Job.scan_id == scan_id)).first()
            options = dict(job.options) if job else {}
            request = ScanRequest(
                seed=Seed(
                    raw=stored.seed_raw, type=SeedType(stored.seed_type), value=stored.seed_value
                ),
                purpose=stored.purpose,
                legal_basis=LegalBasis(stored.legal_basis),
                tools=tuple(options.get("tools") or ()),
                use_cache=bool(options.get("use_cache", True)),
                operator=stored.operator,
                pivot=bool(options.get("pivot", False)),
                parent_scan_id=stored.parent_scan_id,
            )
        operator = self._operator(request)
        refusal: str | None = None
        decision: policy.PolicyDecision | None = None
        if not consent.has_accepted(app.db, operator):
            refusal = "the operator has not accepted the current terms of use"
        else:
            decision = policy.evaluate(
                request.seed,
                purpose=request.purpose,
                legal_basis=request.legal_basis,
                settings=app.settings.scope,
                today=date.today(),
            )
            if not decision.allowed:
                refusal = decision.reason
        try:
            adapters = self.route(request.seed.type, request.tools)
        except ValueError as exc:  # a tool was removed from the config meanwhile
            refusal = refusal or str(exc)
            adapters = []

        with app.db.session() as session:
            stored = session.get(Scan, scan_id)
            if stored is None:  # deleted while it waited
                raise LookupError(f"scan not found: {scan_id}")
            stored.status = str(ScanStatus.REFUSED if refusal else ScanStatus.RUNNING)
            if refusal:
                stored.refusal_reason = refusal
                stored.finished_at = utcnow()
            append_event(
                session,
                actor=operator,
                action="scan.refused" if refusal else "scan.start",
                target=scan_id,
                subject_ref=scan_id,
                details={
                    "seed_type": str(request.seed.type),
                    "queued": True,
                    "reason": refusal,
                    "tools": [a.name for a in adapters],
                },
            )
        if refusal or decision is None:
            return ScanOutcome(scan_id, ScanStatus.REFUSED, refused_reason=refusal)
        outcome = await self._run_scan(scan_id, request, decision, adapters)
        for child in self._follow_ups(scan_id, request, outcome):
            outcome.children.append(self.submit(child).scan_id)
        return outcome

    def _follow_ups(
        self, scan_id: str, request: ScanRequest, outcome: ScanOutcome
    ) -> list[ScanRequest]:
        """Depth-1 follow-up requests for an opted-in infrastructure scan."""
        if not request.pivot or request.parent_scan_id is not None:
            return []
        app = self.app
        with app.db.session() as session:
            stored = session.get(Scan, scan_id)
            if stored is None:
                return []
            planned = pivot.plan(session, app.settings, stored)
            append_event(
                session,
                actor=self._operator(request),
                action="scan.pivot",
                target=scan_id,
                subject_ref=scan_id,
                details={
                    "children": len(planned.seeds),
                    "out_of_scope": planned.out_of_scope,
                    "over_limit": planned.over_limit,
                },
            )
        if planned.out_of_scope:
            outcome.warnings.append(
                f"{planned.out_of_scope} discovered host(s) outside the scope were not scanned"
            )
        if planned.over_limit:
            outcome.warnings.append(
                f"{planned.over_limit} in-scope host(s) over the limit of "
                f"{app.settings.pivot.max_children} follow-up scans were not scanned"
            )
        return [
            ScanRequest(
                seed=seed,
                purpose=request.purpose,
                legal_basis=request.legal_basis,
                tools=request.tools,
                use_cache=request.use_cache,
                operator=request.operator,
                parent_scan_id=scan_id,
            )
            for seed in planned.seeds
        ]

    async def _run_scan(
        self,
        scan_id: str,
        request: ScanRequest,
        decision: policy.PolicyDecision,
        adapters: list[Adapter],
    ) -> ScanOutcome:
        app = self.app
        seed = request.seed
        outcome = ScanOutcome(scan_id, ScanStatus.RUNNING)
        if not request.tools:
            outcome.not_configured = self.not_configured(seed.type)
        if decision.warning:
            outcome.warnings.append(decision.warning)
        if not adapters:
            outcome.warnings.append(f"no enabled tool handles {seed.type} seeds yet")

        try:
            semaphore = asyncio.Semaphore(app.settings.max_parallel_adapters)
            results = await asyncio.gather(
                *(
                    self._run_guarded(a, seed, scan_id, request.use_cache, semaphore)
                    for a in adapters
                )
            )
            outcome.tools = list(results)
            self._correlate(scan_id, seed)
            degraded = any(t.status in _DEGRADED_STATUSES for t in outcome.tools)
            outcome.status = ScanStatus.COMPLETED_DEGRADED if degraded else ScanStatus.COMPLETED
        except asyncio.CancelledError:
            # Cancelled by the operator, or the worker is shutting down. Tool
            # processes are stopped by the sandbox as the cancellation unwinds.
            outcome.status = ScanStatus.CANCELLED
            raise
        except Exception:
            outcome.status = ScanStatus.FAILED
            log.exception("scan.engine_error", scan_id=scan_id)
            raise
        finally:
            with app.db.session() as session:
                stored = session.get(Scan, scan_id)
                if stored is not None:
                    stored.status = str(
                        outcome.status
                        if outcome.status is not ScanStatus.RUNNING
                        else ScanStatus.FAILED
                    )
                    stored.finished_at = utcnow()
                append_event(
                    session,
                    actor=self._operator(request),
                    action="scan.finish",
                    target=scan_id,
                    subject_ref=scan_id,
                    details={
                        "seed_type": str(seed.type),
                        "status": str(outcome.status),
                        "tools": {t.adapter: str(t.status) for t in outcome.tools},
                    },
                )
        return outcome

    async def _run_guarded(
        self,
        adapter: Adapter,
        seed: Seed,
        scan_id: str,
        use_cache: bool,
        semaphore: asyncio.Semaphore,
    ) -> ToolOutcome:
        """Run one adapter. Never raises: every error becomes a tool status."""
        async with semaphore, self._slots[adapter.name]:
            started = self.now()
            health = await self._safe_health(adapter)
            cache_key: str | None = self._cache_key(adapter, seed, health.tool_version)
            cached_from: str | None = None
            result: AdapterResult | None = None

            if health.state in (HealthState.UNAVAILABLE, HealthState.NOT_CONFIGURED):
                result = AdapterResult(status=RunStatus.SKIPPED, error=health.detail)
                cache_key = None
            elif use_cache and health.tool_version and cache_key:
                result, cached_from = self._from_cache(cache_key, started)

            if result is None:
                breaker = self.breaker.status(adapter.name, started)
                if not breaker.allows_run:
                    result = AdapterResult(
                        status=RunStatus.SKIPPED,
                        error=(
                            f"circuit open after {breaker.consecutive_failures} consecutive "
                            f"failures; next attempt after {breaker.opened_until:%Y-%m-%d %H:%M} "
                            f"UTC (last error: {breaker.last_error or '-'})"
                        ),
                    )
                else:
                    result = await self._execute_with_retries(adapter, seed)
                    self.breaker.record(adapter.name, result.status, result.error, self.now())
            result.tool_version = result.tool_version or health.tool_version

            finished = self.now()
            with self.app.db.session() as session:
                run = repo.save_tool_run(
                    session,
                    scan_id=scan_id,
                    adapter=adapter.name,
                    result=result,
                    started_at=started,
                    finished_at=finished,
                    cache_key=cache_key,
                    cached_from=cached_from,
                )
                if (
                    cached_from is None
                    and cache_key
                    and health.tool_version
                    and result.status in _CACHEABLE_STATUSES
                    and self.app.settings.cache_ttl_hours > 0
                ):
                    ttl = timedelta(hours=self.app.settings.cache_ttl_hours)
                    repo.put_cache(session, cache_key, run.id, finished + ttl)

            log.info(
                "tool.finished",
                scan_id=scan_id,
                adapter=adapter.name,
                status=str(result.status),
                findings=len(result.findings),
                cache_hit=cached_from is not None,
                error=result.error,
            )
            return ToolOutcome(
                adapter=adapter.name,
                status=result.status,
                findings=len(result.findings),
                error=result.error,
                cache_hit=cached_from is not None,
            )

    async def _execute_with_retries(self, adapter: Adapter, seed: Seed) -> AdapterResult:
        """Run the adapter; retry transient failures with exponential backoff."""
        settings = adapter.settings
        attempts = 1 + settings.retries
        artifacts = []
        errors: list[str] = []
        result = AdapterResult(status=RunStatus.FAILED, error="not run")
        for attempt in range(1, attempts + 1):
            result = await self._execute(adapter, seed)
            artifacts.extend(result.artifacts)
            if result.error:
                errors.append(f"attempt {attempt}: {result.error}")
            if not (result.status is RunStatus.FAILED and result.retryable) or attempt == attempts:
                break
            delay = backoff_delay(attempt, settings.retry_backoff_seconds, rand=self.rand)
            log.warning(
                "tool.retry",
                adapter=adapter.name,
                attempt=attempt,
                delay=round(delay, 2),
                error=result.error,
            )
            await self.sleep(delay)
        result.artifacts = list({(a.name, a.sha256): a for a in artifacts}.values())
        result.stats = {**result.stats, "attempts": attempt}
        if attempt > 1:
            result.error = (
                "; ".join(errors)
                if result.status is not RunStatus.OK
                else (f"succeeded on attempt {attempt}; " + "; ".join(errors))
            )
        return result

    async def _execute(self, adapter: Adapter, seed: Seed) -> AdapterResult:
        settings = adapter.settings
        workdir = Path(tempfile.mkdtemp(prefix=f"lynx-{adapter.name}-"))
        ctx = RunContext(
            sandbox=self.sandbox,
            artifacts=self.app.artifacts,
            workdir=workdir,
            timeout=settings.timeout_seconds,
            options=adapter.options,
            policy=self.sensitive,
            rate_limiter=self.rate_limiter,
            budget=self.budget,
        )
        limit = settings.timeout_seconds + self.app.settings.sandbox.kill_grace_seconds
        try:
            return await asyncio.wait_for(
                adapter.run(seed, ctx), timeout=limit + self.engine_timeout_margin
            )
        except TimeoutError:
            return AdapterResult(
                status=RunStatus.TIMEOUT,
                error=f"engine time limit exceeded ({limit + self.engine_timeout_margin:.0f}s)",
                artifacts=list(ctx.stored),
            )
        except Exception as exc:
            log.exception("adapter.crashed", adapter=adapter.name)
            return AdapterResult(
                status=RunStatus.FAILED,
                error=f"adapter error: {type(exc).__name__}: {exc}",
                artifacts=list(ctx.stored),
            )
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def _cache_key(self, adapter: Adapter, seed: Seed, tool_version: str | None) -> str:
        payload = {
            "adapter": adapter.name,
            "tool_version": tool_version,
            "seed_type": str(seed.type),
            "seed": seed.value,
            "options": adapter.cache_options(),
        }
        encoded = json.dumps(payload, sort_keys=True, default=str).encode()
        return hashlib.sha256(encoded).hexdigest()

    def _from_cache(self, key: str, now: datetime) -> tuple[AdapterResult | None, str | None]:
        with self.app.db.session() as session:
            run = repo.lookup_cache(session, key, now)
            if run is None:
                return None, None
            return repo.result_from_tool_run(session, run), run.id

    # -- correlation -------------------------------------------------------------

    def _correlate(self, scan_id: str, seed: Seed) -> None:
        methodology = {name: a.methodology for name, a in self.adapters.items()}
        seed_ref = seed_entity_ref(seed)
        with self.app.db.session() as session:
            rows = session.scalars(select(FindingRow).where(FindingRow.scan_id == scan_id)).all()
            records = [
                FindingRecord(
                    entity_type=EntityType(r.entity.type),
                    entity_key=r.entity.key,
                    entity_display=r.entity.display,
                    adapter=r.adapter,
                    kind=FindingKind(r.kind),
                    polarity=Polarity(r.polarity),
                    confidence=r.confidence,
                    attributes=r.attributes,
                )
                for r in rows
            ]
            result = correlate(seed_ref, records, methodology)

            ids: dict[EntityRef, str] = {}

            def entity_id(ref: EntityRef) -> str:
                if ref not in ids:
                    ids[ref] = repo.upsert_entity(session, ref.type, ref.key, ref.display).id
                return ids[ref]

            entity_id(seed_ref)
            for ref, a in result.assessments.items():
                session.add(
                    Assessment(
                        scan_id=scan_id,
                        entity_id=entity_id(ref),
                        score=a.score,
                        status=str(a.status),
                        sources=list(a.sources),
                        contradicted_by=list(a.contradicted_by),
                    )
                )
            for edge in result.edges:
                session.add(
                    RelationshipRow(
                        scan_id=scan_id,
                        src_entity_id=entity_id(edge.src),
                        dst_entity_id=entity_id(edge.dst),
                        type=str(edge.type),
                        confidence=round(edge.confidence, 4),
                        attributes=dict(edge.attributes),
                    )
                )
