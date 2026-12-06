"""Data retention and erasure.

* :func:`purge_expired` deletes every scan whose retention period has ended.
* :func:`forget` deletes everything about one value (a username, email, ...),
  including every scan that found or mentioned it, for erasure requests.

Both delete the scans' tool runs, findings, assessments, relationships, cache
entries and default report directory, then raw artifacts no other run still
references, then entities no longer referenced by anything. The personal data in
those scans' audit events (seed, purpose) is erased; the rest of each event and
the hash chain stay intact. On SQLite, ``secure_delete`` is on and the WAL is
checkpointed so deleted content is overwritten on disk.
"""

from __future__ import annotations

import shutil
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, or_, select, text, union
from sqlalchemy.orm import Session

from lynxgaze.domain import EntityType, Seed, SeedType
from lynxgaze.engine.normalize import image_key, username_key
from lynxgaze.guardrails.audit import append_event, redact_subjects
from lynxgaze.storage import uploads
from lynxgaze.storage.artifacts import ArtifactStore
from lynxgaze.storage.db import Database
from lynxgaze.storage.models import (
    ArtifactRef,
    Assessment,
    CacheEntry,
    Entity,
    FindingRow,
    Job,
    RelationshipRow,
    Scan,
    ToolRun,
)
from lynxgaze.storage.uploads import is_upload

# Files in the artifact store that no database row references are deleted only
# when older than this, so a scan that is writing evidence right now is not hit.
ORPHAN_FILE_MIN_AGE_SECONDS = 24 * 3600
_CHUNK = 500

_SEED_ENTITY_TYPE = {
    SeedType.USERNAME: EntityType.USERNAME,
    SeedType.EMAIL: EntityType.EMAIL,
    SeedType.PHONE: EntityType.PHONE,
    SeedType.DOMAIN: EntityType.DOMAIN,
    SeedType.IP: EntityType.IP,
    SeedType.URL: EntityType.URL,
    SeedType.IMAGE: EntityType.IMAGE,
    SeedType.NAME: EntityType.PERSON_NAME,
}


@dataclass
class DeletionReport:
    scans: int = 0
    tool_runs: int = 0
    findings: int = 0
    artifacts_deleted: int = 0
    bytes_freed: int = 0
    entities_deleted: int = 0
    audit_events_redacted: int = 0
    report_dirs_deleted: int = 0
    uploads_deleted: int = 0
    scan_ids: list[str] = field(default_factory=list)
    dry_run: bool = False

    def counts(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("scan_ids")
        return data


def _chunks(items: list[str]) -> Iterable[list[str]]:
    for start in range(0, len(items), _CHUNK):
        yield items[start : start + _CHUNK]


def _count(session: Session, model: Any, column: Any, ids: list[str]) -> int:
    total = 0
    for chunk in _chunks(ids):
        total += (
            session.scalar(select(func.count()).select_from(model).where(column.in_(chunk))) or 0
        )
    return total


def _uploads_dir(reports_dir: Path) -> Path:
    """Uploads live next to the reports in the data directory (see Settings)."""
    return reports_dir.parent / "uploads"


def delete_scans(
    session: Session,
    scan_ids: list[str],
    *,
    artifacts: ArtifactStore,
    reports_dir: Path,
    dry_run: bool = False,
) -> DeletionReport:
    report = DeletionReport(scan_ids=list(scan_ids), dry_run=dry_run, scans=len(scan_ids))
    if not scan_ids:
        return report
    run_ids: list[str] = []
    for chunk in _chunks(scan_ids):
        run_ids += list(session.scalars(select(ToolRun.id).where(ToolRun.scan_id.in_(chunk))))
    report.tool_runs = len(run_ids)
    report.findings = _count(session, FindingRow, FindingRow.scan_id, scan_ids)

    candidate_hashes: set[str] = set()
    for chunk in _chunks(run_ids):
        candidate_hashes.update(
            session.scalars(select(ArtifactRef.sha256).where(ArtifactRef.tool_run_id.in_(chunk)))
        )
    if dry_run:
        return report

    image_seeds: set[str] = set()
    for chunk in _chunks(scan_ids):
        image_seeds.update(
            session.scalars(
                select(Scan.seed_value).where(Scan.id.in_(chunk), Scan.seed_type == "image")
            )
        )
    for chunk in _chunks(run_ids):
        session.execute(delete(CacheEntry).where(CacheEntry.tool_run_id.in_(chunk)))
        session.execute(delete(ArtifactRef).where(ArtifactRef.tool_run_id.in_(chunk)))
    for chunk in _chunks(scan_ids):
        session.execute(delete(Job).where(Job.scan_id.in_(chunk)))
        session.execute(delete(FindingRow).where(FindingRow.scan_id.in_(chunk)))
        session.execute(delete(Assessment).where(Assessment.scan_id.in_(chunk)))
        session.execute(delete(RelationshipRow).where(RelationshipRow.scan_id.in_(chunk)))
        session.execute(delete(ToolRun).where(ToolRun.scan_id.in_(chunk)))
        session.execute(delete(Scan).where(Scan.id.in_(chunk)))
    session.flush()

    still_used: set[str] = set()
    hashes = sorted(candidate_hashes)
    for chunk in _chunks(hashes):
        still_used.update(
            session.scalars(select(ArtifactRef.sha256).where(ArtifactRef.sha256.in_(chunk)))
        )
    for digest in candidate_hashes - still_used:
        path = artifacts.path_for(digest)
        size = path.stat().st_size if path.is_file() else 0
        if artifacts.delete(digest):
            report.artifacts_deleted += 1
            report.bytes_freed += size

    uploads_dir = _uploads_dir(reports_dir)
    for value in sorted(image_seeds):
        path = Path(value)
        still = session.scalar(
            select(func.count()).select_from(Scan).where(Scan.seed_value == value)
        )
        if not still and is_upload(path, uploads_dir) and path.is_file():
            path.unlink()
            report.uploads_deleted += 1

    report.entities_deleted = delete_orphan_entities(session)
    report.audit_events_redacted = redact_subjects(session, scan_ids)
    for scan_id in scan_ids:
        target = reports_dir / scan_id
        if target.is_dir():
            shutil.rmtree(target)
            report.report_dirs_deleted += 1
    return report


def delete_orphan_entities(session: Session) -> int:
    referenced = union(
        select(FindingRow.entity_id),
        select(Assessment.entity_id),
        select(RelationshipRow.src_entity_id),
        select(RelationshipRow.dst_entity_id),
    ).subquery()
    result = session.execute(
        delete(Entity)
        .where(Entity.id.not_in(select(referenced.c[0])))
        .execution_options(synchronize_session=False)
    )
    return getattr(result, "rowcount", 0) or 0


def sweep_orphan_files(
    session: Session, artifacts: ArtifactStore, *, min_age_seconds: float, now: float | None = None
) -> tuple[int, int]:
    """Delete stored files no row references (e.g. left by a crashed run)."""
    if not artifacts.root.is_dir():
        return 0, 0
    known = set(session.scalars(select(ArtifactRef.sha256).distinct()))
    cutoff = (now if now is not None else time.time()) - min_age_seconds
    count = freed = 0
    for path in artifacts.root.glob("??/??/*"):
        if not path.is_file() or path.name in known or path.name.startswith(".tmp-"):
            continue
        stat = path.stat()
        if stat.st_mtime > cutoff:
            continue
        if len(path.name) == 64:
            artifacts.delete(path.name)
            count += 1
            freed += stat.st_size
    return count, freed


def _compact(db: Database) -> None:
    """Make SQLite rewrite pages now, so deleted data leaves the WAL and free pages."""
    if db.engine.dialect.name != "sqlite":
        return
    with db.engine.connect() as conn:
        conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))


def purge_expired(
    db: Database,
    artifacts: ArtifactStore,
    reports_dir: Path,
    *,
    now: datetime,
    actor: str,
    dry_run: bool = False,
) -> DeletionReport:
    with db.session() as session:
        ids = list(session.scalars(select(Scan.id).where(Scan.expires_at <= now)))
        report = delete_scans(
            session, ids, artifacts=artifacts, reports_dir=reports_dir, dry_run=dry_run
        )
        if not dry_run:
            files, freed = sweep_orphan_files(
                session, artifacts, min_age_seconds=ORPHAN_FILE_MIN_AGE_SECONDS
            )
            report.artifacts_deleted += files
            report.bytes_freed += freed
            referenced = set(
                session.scalars(select(Scan.seed_value).where(Scan.seed_type == "image"))
            )
            report.uploads_deleted += uploads.sweep_orphans(
                _uploads_dir(reports_dir), {str(Path(v).resolve()) for v in referenced}
            )
            if ids or files or report.uploads_deleted:
                append_event(
                    session, actor=actor, action="retention.purge", details=report.counts()
                )
    if not dry_run and (ids or report.artifacts_deleted):
        _compact(db)
    return report


def entities_for(session: Session, seed: Seed) -> list[str]:
    """Entity ids that represent this value, including accounts derived from it."""
    etype = _SEED_ENTITY_TYPE[seed.type]
    if seed.type is SeedType.USERNAME:
        key = username_key(seed.value)
    elif seed.type is SeedType.IMAGE:
        key = image_key(Path(seed.value))
    else:
        key = seed.value
    conditions = [(Entity.type == str(etype)) & (Entity.key == key)]
    account_suffix = None
    if seed.type is SeedType.USERNAME:
        account_suffix = f"/{key}"
    elif seed.type is SeedType.EMAIL:
        account_suffix = f"/email:{seed.value.lower()}"
    if account_suffix:
        conditions.append(
            (Entity.type == str(EntityType.ACCOUNT))
            & (Entity.key.like(f"%{_escape(account_suffix)}", "\\"))
        )
    return list(session.scalars(select(Entity.id).where(or_(*conditions))))


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def scans_for(session: Session, seed: Seed, entity_ids: list[str]) -> list[str]:
    """Scans that were run on this value, or that found or mentioned it."""
    ids: set[str] = set()
    if seed.type is SeedType.USERNAME:
        seed_match = func.lower(Scan.seed_value) == seed.value.lower()
    else:
        seed_match = Scan.seed_value == seed.value
    ids.update(session.scalars(select(Scan.id).where(Scan.seed_type == str(seed.type), seed_match)))
    for chunk in _chunks(entity_ids):
        ids.update(
            session.scalars(select(FindingRow.scan_id).where(FindingRow.entity_id.in_(chunk)))
        )
        ids.update(
            session.scalars(select(Assessment.scan_id).where(Assessment.entity_id.in_(chunk)))
        )
        ids.update(
            session.scalars(
                select(RelationshipRow.scan_id).where(
                    RelationshipRow.src_entity_id.in_(chunk)
                    | RelationshipRow.dst_entity_id.in_(chunk)
                )
            )
        )
    return sorted(ids)


def forget(
    db: Database,
    artifacts: ArtifactStore,
    reports_dir: Path,
    seed: Seed,
    *,
    actor: str,
    dry_run: bool = False,
) -> DeletionReport:
    with db.session() as session:
        entity_ids = entities_for(session, seed)
        scan_ids = scans_for(session, seed, entity_ids)
        report = delete_scans(
            session, scan_ids, artifacts=artifacts, reports_dir=reports_dir, dry_run=dry_run
        )
        if not dry_run:
            # Entities of this value that are now unreferenced were removed above;
            # remove any that survived (e.g. never part of a scan's findings).
            for chunk in _chunks(entity_ids):
                report.entities_deleted += (
                    getattr(
                        session.execute(
                            delete(Entity)
                            .where(Entity.id.in_(chunk))
                            .execution_options(synchronize_session=False)
                        ),
                        "rowcount",
                        0,
                    )
                    or 0
                )
            append_event(
                session,
                actor=actor,
                action="data.forget",
                details={"seed_type": str(seed.type), **report.counts()},
                # Record that an erasure happened without keeping what was erased.
                sensitive={"value": seed.value},
                retain_sensitive=False,
            )
    if not dry_run:
        _compact(db)
    return report
