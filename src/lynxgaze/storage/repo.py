"""Persistence helpers used by the engine and reports."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    Polarity,
    RawArtifact,
    RunStatus,
    utcnow,
)
from lynxgaze.storage.models import (
    ArtifactRef,
    CacheEntry,
    Entity,
    FindingRow,
    Scan,
    ToolRun,
)


def upsert_entity(
    session: Session,
    etype: EntityType | str,
    key: str,
    display: str,
    seen_at: datetime | None = None,
) -> Entity:
    seen = seen_at or utcnow()
    type_value = str(etype)
    entity = session.scalars(
        select(Entity).where(Entity.type == type_value, Entity.key == key)
    ).first()
    if entity is None:
        entity = Entity(type=type_value, key=key, display=display, first_seen=seen, last_seen=seen)
        session.add(entity)
        session.flush()
    else:
        entity.last_seen = max(entity.last_seen, seen)
    return entity


def save_tool_run(
    session: Session,
    *,
    scan_id: str,
    adapter: str,
    result: AdapterResult,
    started_at: datetime,
    finished_at: datetime,
    cache_key: str | None,
    cached_from: str | None = None,
) -> ToolRun:
    run = ToolRun(
        scan_id=scan_id,
        adapter=adapter,
        tool_version=result.tool_version,
        status=str(result.status),
        error=result.error,
        command=list(result.command),
        exit_code=result.exit_code,
        stats=dict(result.stats),
        cache_key=cache_key,
        cached_from=cached_from,
        started_at=started_at,
        finished_at=finished_at,
    )
    session.add(run)
    session.flush()
    for art in result.artifacts:
        session.add(
            ArtifactRef(
                tool_run_id=run.id,
                name=art.name,
                sha256=art.sha256,
                size=art.size,
                media_type=art.media_type,
            )
        )
    entity_cache: dict[tuple[str, str], Entity] = {}
    for f in result.findings:
        ek = (str(f.entity_type), f.entity_key)
        entity = entity_cache.get(ek)
        if entity is None:
            entity = upsert_entity(
                session, f.entity_type, f.entity_key, f.entity_display, f.observed_at
            )
            entity_cache[ek] = entity
        session.add(
            FindingRow(
                scan_id=scan_id,
                tool_run_id=run.id,
                entity_id=entity.id,
                adapter=f.adapter,
                kind=str(f.kind),
                polarity=str(f.polarity),
                confidence=f.confidence,
                observed_at=f.observed_at,
                attributes=f.attributes,
                artifact_sha256=f.artifact_sha256,
                artifact_locator=f.artifact_locator,
            )
        )
    session.flush()
    return run


def result_from_tool_run(session: Session, run: ToolRun) -> AdapterResult:
    """Rebuild an AdapterResult from a stored run (used for cache hits)."""
    findings = []
    for row in run.findings:
        findings.append(
            Finding(
                adapter=row.adapter,
                kind=FindingKind(row.kind),
                polarity=Polarity(row.polarity),
                entity_type=EntityType(row.entity.type),
                entity_key=row.entity.key,
                entity_display=row.entity.display,
                confidence=row.confidence,
                observed_at=row.observed_at,
                attributes=row.attributes,
                artifact_sha256=row.artifact_sha256,
                artifact_locator=row.artifact_locator,
            )
        )
    return AdapterResult(
        status=RunStatus(run.status),
        findings=findings,
        artifacts=[
            RawArtifact(name=a.name, sha256=a.sha256, size=a.size, media_type=a.media_type)
            for a in run.artifacts
        ],
        error=run.error,
        command=list(run.command),
        exit_code=run.exit_code,
        stats=dict(run.stats),
        tool_version=run.tool_version,
    )


def lookup_cache(session: Session, key: str, now: datetime) -> ToolRun | None:
    entry = session.get(CacheEntry, key)
    if entry is None:
        return None
    if entry.expires_at <= now:
        session.delete(entry)
        session.flush()
        return None
    return session.get(ToolRun, entry.tool_run_id)


def put_cache(session: Session, key: str, tool_run_id: str, expires_at: datetime) -> None:
    session.execute(delete(CacheEntry).where(CacheEntry.key == key))
    session.add(CacheEntry(key=key, tool_run_id=tool_run_id, expires_at=expires_at))
    session.flush()


def get_scan(session: Session, scan_id: str) -> Scan | None:
    scan = session.get(Scan, scan_id)
    if scan is None and len(scan_id) >= 6:
        # Allow unambiguous id prefixes on the command line.
        matches = list(session.scalars(select(Scan).where(Scan.id.startswith(scan_id)).limit(2)))
        if len(matches) == 1:
            scan = matches[0]
    return scan


def recent_scans(session: Session, limit: int = 20) -> list[Scan]:
    return list(session.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(limit)))
