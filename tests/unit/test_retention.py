"""Retention purge, erasure (forget) and audit redaction."""

from __future__ import annotations

import os
import time
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, update

from lynxgaze.classify import normalize
from lynxgaze.context import AppContext
from lynxgaze.domain import LegalBasis, SeedType, utcnow
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.guardrails import consent
from lynxgaze.guardrails.audit import verify_chain
from lynxgaze.storage import retention
from lynxgaze.storage.models import AuditEvent, Entity, FindingRow, Scan, ToolRun

from ..fakes import FakeAdapter, account_finding

PURPOSE = "retention and erasure testing"


@pytest.fixture
def ctx(app_ctx: AppContext) -> AppContext:
    consent.accept(app_ctx.db, app_ctx.operator)
    return app_ctx


async def _scan(
    ctx: AppContext, user: str, findings_for: list[tuple[str, str]] | None = None
) -> str:
    findings = [
        account_finding("a", platform, u) for platform, u in (findings_for or [("x.com", user)])
    ]
    orch = Orchestrator(ctx, {"a": FakeAdapter("a", findings=findings)})
    outcome = await orch.scan(
        ScanRequest(normalize(user, SeedType.USERNAME), PURPOSE, LegalBasis.OTHER, use_cache=False)
    )
    report_dir = ctx.settings.reports_dir / outcome.scan_id
    report_dir.mkdir(parents=True)
    (report_dir / "report.json").write_text("{}")
    return outcome.scan_id


def _expire(ctx: AppContext, scan_id: str) -> None:
    with ctx.db.session() as s:
        s.execute(
            update(Scan).where(Scan.id == scan_id).values(expires_at=utcnow() - timedelta(days=1))
        )


def _db_bytes(ctx: AppContext) -> bytes:
    data = b""
    for suffix in ("", "-wal"):
        path = Path(str(ctx.settings.data_dir / "lynxgaze.db") + suffix)
        if path.exists():
            data += path.read_bytes()
    return data


async def test_purge_deletes_only_expired_scans_and_their_evidence(ctx: AppContext) -> None:
    old = await _scan(ctx, "zqxexpired")
    keep = await _scan(ctx, "zqxkeep")
    with ctx.db.session() as s:
        old_hashes = {
            a.sha256
            for r in s.scalars(select(ToolRun).where(ToolRun.scan_id == old))
            for a in r.artifacts
        }
    _expire(ctx, old)

    dry = retention.purge_expired(
        ctx.db, ctx.artifacts, ctx.settings.reports_dir, now=utcnow(), actor="t", dry_run=True
    )
    assert dry.scans == 1 and dry.dry_run
    with ctx.db.session() as s:
        assert s.get(Scan, old) is not None

    result = retention.purge_expired(
        ctx.db, ctx.artifacts, ctx.settings.reports_dir, now=utcnow(), actor="t"
    )
    assert result.scans == 1
    assert result.artifacts_deleted == len(old_hashes) and result.bytes_freed > 0
    assert result.report_dirs_deleted == 1
    assert result.audit_events_redacted == 1  # scan.start (scan.finish holds no personal data)
    with ctx.db.session() as s:
        assert s.get(Scan, old) is None
        assert s.get(Scan, keep) is not None
        assert not s.scalars(select(FindingRow).where(FindingRow.scan_id == old)).all()
        keys = set(s.scalars(select(Entity.key)))
    assert "x.com/zqxexpired" not in keys and "x.com/zqxkeep" in keys
    assert not any(ctx.artifacts.exists(h) for h in old_hashes)
    assert not (ctx.settings.reports_dir / old).exists()
    assert (ctx.settings.reports_dir / keep).exists()

    check = verify_chain(ctx.db)
    assert check.ok and check.redacted == 1
    if ctx.db.engine.dialect.name == "sqlite":  # file-level check: SQLite only
        assert b"zqxexpired" not in _db_bytes(ctx)  # secure_delete + checkpoint
        assert b"zqxkeep" in _db_bytes(ctx)


async def test_shared_artifacts_survive_until_last_reference(ctx: AppContext) -> None:
    first = await _scan(ctx, "zqxsame")
    second = await _scan(ctx, "zqxsame")  # same raw output -> same sha256
    _expire(ctx, first)
    result = retention.purge_expired(
        ctx.db, ctx.artifacts, ctx.settings.reports_dir, now=utcnow(), actor="t"
    )
    assert result.scans == 1 and result.artifacts_deleted == 0
    with ctx.db.session() as s:
        (run,) = s.scalars(select(ToolRun).where(ToolRun.scan_id == second)).all()
        assert all(ctx.artifacts.exists(a.sha256) for a in run.artifacts)


async def test_old_orphan_files_are_swept_but_fresh_ones_kept(ctx: AppContext) -> None:
    old = ctx.artifacts.put(b"left by a crashed run", "stdout")
    fresh = ctx.artifacts.put(b"being written right now", "stdout")
    week_ago = time.time() - 7 * 24 * 3600
    os.utime(ctx.artifacts.path_for(old.sha256), (week_ago, week_ago))
    result = retention.purge_expired(
        ctx.db, ctx.artifacts, ctx.settings.reports_dir, now=utcnow(), actor="t"
    )
    assert result.artifacts_deleted == 1
    assert not ctx.artifacts.exists(old.sha256)
    assert ctx.artifacts.exists(fresh.sha256)


async def test_forget_erases_every_scan_that_found_or_mentioned_the_value(ctx: AppContext) -> None:
    own = await _scan(ctx, "zqxalice")
    mention = await _scan(ctx, "zqxbob", [("y.com", "zqxbob"), ("z.com", "ZqxAlice")])
    other = await _scan(ctx, "zqxcarol")
    seed = normalize("zqxalice", SeedType.USERNAME)

    preview = retention.forget(
        ctx.db, ctx.artifacts, ctx.settings.reports_dir, seed, actor="t", dry_run=True
    )
    assert sorted(preview.scan_ids) == sorted([own, mention])

    result = retention.forget(ctx.db, ctx.artifacts, ctx.settings.reports_dir, seed, actor="t")
    assert result.scans == 2
    with ctx.db.session() as s:
        assert s.get(Scan, other) is not None
        assert {s.get(Scan, own), s.get(Scan, mention)} == {None}
        events = s.scalars(select(AuditEvent)).all()
    forget_event = events[-1]
    assert forget_event.action == "data.forget"
    assert forget_event.sensitive is None and forget_event.sensitive_digest
    for e in events:  # the value survives nowhere in the audit log
        assert "zqxalice" not in f"{e.target} {e.details} {e.sensitive}".lower()
    if ctx.db.engine.dialect.name == "sqlite":
        assert b"zqxalice" not in _db_bytes(ctx).lower()
    assert verify_chain(ctx.db).ok
