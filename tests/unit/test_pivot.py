"""Depth-1 follow-up scans of in-scope infrastructure (M6)."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from lynxgaze.classify import normalize
from lynxgaze.config import PivotSettings, ScopeDefinition, WorkerSettings
from lynxgaze.context import AppContext
from lynxgaze.domain import (
    EntityType,
    Finding,
    FindingKind,
    LegalBasis,
    Polarity,
    ScanStatus,
    SeedType,
)
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.engine.pivot import PivotError
from lynxgaze.guardrails import consent
from lynxgaze.storage.models import AuditEvent, Scan
from lynxgaze.worker import Worker

from ..fakes import FakeAdapter

PURPOSE = "external attack surface review for the client"


def _asset(etype: EntityType, key: str, confidence: float) -> Finding:
    return Finding(
        adapter="infra",
        kind=FindingKind.ASSET_DISCOVERED,
        polarity=Polarity.POSITIVE,
        entity_type=etype,
        entity_key=key,
        entity_display=key,
        confidence=confidence,
    )


FOUND = [
    _asset(EntityType.HOSTNAME, "www.example.com", 0.9),
    _asset(EntityType.HOSTNAME, "mail.example.com", 0.5),
    _asset(EntityType.IP, "192.0.2.10", 0.7),
    _asset(EntityType.HOSTNAME, "cdn.example-cdn.net", 0.9),  # outside every scope
    _asset(EntityType.IP, "198.51.100.7", 0.9),  # outside every scope
    _asset(EntityType.HOSTNAME, "shop.example.org", 0.9),  # in a different scope
]


@pytest.fixture
def ctx(app_ctx: AppContext) -> AppContext:
    consent.accept(app_ctx.db, app_ctx.operator)
    app_ctx.settings.scope.scopes.extend(
        [
            ScopeDefinition(  # type: ignore[list-item]
                name="client-a",
                authorization_ref="SOW-1",
                domains=["example.com"],
                cidrs=["192.0.2.0/24"],
            ),
            ScopeDefinition(name="client-b", authorization_ref="SOW-2", domains=["example.org"]),  # type: ignore[list-item]
        ]
    )
    app_ctx.settings.worker = WorkerSettings(
        poll_seconds=0.05, heartbeat_seconds=0.05, stale_after_seconds=1
    )
    return app_ctx


def _infra() -> FakeAdapter:
    adapter = FakeAdapter("infra", findings=FOUND)
    adapter.seed_types = frozenset({SeedType.DOMAIN, SeedType.IP})  # type: ignore[misc]
    return adapter


def _request(value: str = "example.com", **kw: object) -> ScanRequest:
    return ScanRequest(
        seed=normalize(value, SeedType.DOMAIN),
        purpose=PURPOSE,
        legal_basis=LegalBasis.AUTHORIZED_ENGAGEMENT,
        **kw,  # type: ignore[arg-type]
    )


def _scans(ctx: AppContext) -> dict[str, Scan]:
    with ctx.db.session() as s:
        return {scan.seed_value: scan for scan in s.scalars(select(Scan))}


async def test_follow_ups_stay_inside_the_parent_scope(ctx: AppContext) -> None:
    outcome = await Orchestrator(ctx, {"infra": _infra()}).scan(_request(pivot=True))
    assert outcome.status is ScanStatus.COMPLETED
    scans = _scans(ctx)
    children = {v for v, s in scans.items() if s.parent_scan_id == outcome.scan_id}
    assert children == {"www.example.com", "mail.example.com", "192.0.2.10"}
    assert len(outcome.children) == 3
    assert any("3 discovered host(s) outside the scope" in w for w in outcome.warnings)
    # Depth one: the follow-ups found the same hosts but did not pivot again.
    assert len(scans) == 4
    assert all(scans[c].scope_name == "client-a" for c in children)
    with ctx.db.session() as s:
        event = s.scalars(select(AuditEvent).where(AuditEvent.action == "scan.pivot")).one()
    assert event.details == {"children": 3, "out_of_scope": 3, "over_limit": 0}


async def test_follow_ups_are_capped_highest_score_first(ctx: AppContext) -> None:
    ctx.settings.pivot = PivotSettings(max_children=1)
    outcome = await Orchestrator(ctx, {"infra": _infra()}).scan(_request(pivot=True))
    scans = _scans(ctx)
    children = [v for v, s in scans.items() if s.parent_scan_id == outcome.scan_id]
    assert children == ["www.example.com"]
    assert any("2 in-scope host(s) over the limit of 1" in w for w in outcome.warnings)


async def test_no_follow_ups_unless_asked(ctx: AppContext) -> None:
    outcome = await Orchestrator(ctx, {"infra": _infra()}).scan(_request())
    assert outcome.children == [] and len(_scans(ctx)) == 1


def test_person_seeds_never_pivot(ctx: AppContext) -> None:
    orch = Orchestrator(ctx, {"infra": _infra()})
    request = ScanRequest(
        normalize("mozilla", SeedType.USERNAME), PURPOSE, LegalBasis.OTHER, pivot=True
    )
    with pytest.raises(PivotError):
        orch.submit(request)
    with ctx.db.session() as s:
        assert s.scalars(select(Scan)).all() == []


async def test_worker_queues_follow_ups_as_their_own_jobs(ctx: AppContext) -> None:
    orch = Orchestrator(ctx, {"infra": _infra()})
    parent = orch.submit(_request(pivot=True))
    await Worker(ctx, orch).run(once=True)  # runs the parent, then the queued follow-ups
    scans = _scans(ctx)
    assert len(scans) == 4
    assert all(s.status == ScanStatus.COMPLETED for s in scans.values())
    children = [s for s in scans.values() if s.parent_scan_id == parent.scan_id]
    assert len(children) == 3
