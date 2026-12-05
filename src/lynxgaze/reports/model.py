"""The report data model. JSON, GraphML and HTML outputs are all built from it.

The JSON Schema for this model is published at ``docs/report.schema.json``
(``REPORT_SCHEMA_VERSION`` is bumped on any incompatible change).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from lynxgaze import __version__
from lynxgaze.domain import utcnow
from lynxgaze.storage.models import Assessment, Entity, FindingRow, RelationshipRow, Scan

REPORT_SCHEMA_VERSION = "1.0"

DISCLAIMER = (
    "Results are leads, not facts. They come from automated tools that check public "
    "websites and are often wrong. 'unverified' means one tool reported it; "
    "'corroborated' means two or more tools agree; 'contested' means tools disagree. "
    "A matching username on two sites does not show that the same person owns both. "
    "Verify before acting, and use this data only for the recorded lawful purpose."
)


class SeedOut(BaseModel):
    raw: str
    type: str
    value: str


class ScanOut(BaseModel):
    id: str
    seed: SeedOut
    status: str
    operator: str
    purpose: str
    legal_basis: str
    scope: str | None
    consent_version: str
    refusal_reason: str | None
    created_at: datetime
    finished_at: datetime | None
    expires_at: datetime


class ArtifactOut(BaseModel):
    name: str
    sha256: str
    size: int
    media_type: str


class ToolRunOut(BaseModel):
    id: str
    adapter: str
    tool_version: str | None
    status: str
    error: str | None
    command: list[str]
    exit_code: int | None
    stats: dict[str, Any]
    started_at: datetime
    finished_at: datetime | None
    duration_s: float | None
    cache_hit: bool
    cached_from: str | None
    artifacts: list[ArtifactOut]


class EntityOut(BaseModel):
    id: str
    type: str
    key: str
    display: str
    score: float | None = None
    status: str | None = None
    sources: list[str] = Field(default_factory=list)
    contradicted_by: list[str] = Field(default_factory=list)


class FindingOut(BaseModel):
    id: str
    tool_run_id: str
    adapter: str
    entity_id: str
    kind: str
    polarity: str
    confidence: float
    observed_at: datetime
    attributes: dict[str, Any]
    artifact_sha256: str | None
    artifact_locator: str | None


class RelationshipOut(BaseModel):
    src: str
    dst: str
    type: str
    confidence: float
    attributes: dict[str, Any]


class Summary(BaseModel):
    entities_by_status: dict[str, int]
    tools_by_status: dict[str, int]
    findings_total: int


class Generator(BaseModel):
    name: str = "lynxgaze"
    version: str = __version__


class Report(BaseModel):
    schema_version: str = REPORT_SCHEMA_VERSION
    generator: Generator = Field(default_factory=Generator)
    generated_at: datetime = Field(default_factory=utcnow)
    disclaimer: str = DISCLAIMER
    scan: ScanOut
    summary: Summary
    tool_runs: list[ToolRunOut]
    entities: list[EntityOut]
    findings: list[FindingOut]
    relationships: list[RelationshipOut]


def build_report(session: Session, scan: Scan) -> Report:
    runs = []
    for run in scan.tool_runs:
        duration = (run.finished_at - run.started_at).total_seconds() if run.finished_at else None
        runs.append(
            ToolRunOut(
                id=run.id,
                adapter=run.adapter,
                tool_version=run.tool_version,
                status=run.status,
                error=run.error,
                command=list(run.command),
                exit_code=run.exit_code,
                stats=dict(run.stats),
                started_at=run.started_at,
                finished_at=run.finished_at,
                duration_s=round(duration, 3) if duration is not None else None,
                cache_hit=run.cached_from is not None,
                cached_from=run.cached_from,
                artifacts=[
                    ArtifactOut(name=a.name, sha256=a.sha256, size=a.size, media_type=a.media_type)
                    for a in run.artifacts
                ],
            )
        )

    assessments = session.scalars(select(Assessment).where(Assessment.scan_id == scan.id)).all()
    relationships = session.scalars(
        select(RelationshipRow).where(RelationshipRow.scan_id == scan.id)
    ).all()
    entity_ids = {a.entity_id for a in assessments}
    for r in relationships:
        entity_ids.update((r.src_entity_id, r.dst_entity_id))
    entities = {
        e.id: e for e in session.scalars(select(Entity).where(Entity.id.in_(entity_ids))).all()
    }
    by_entity = {a.entity_id: a for a in assessments}

    entity_out = []
    for eid, e in entities.items():
        a = by_entity.get(eid)
        entity_out.append(
            EntityOut(
                id=e.id,
                type=e.type,
                key=e.key,
                display=e.display,
                score=a.score if a else None,
                status=a.status if a else None,
                sources=list(a.sources) if a else [],
                contradicted_by=list(a.contradicted_by) if a else [],
            )
        )
    entity_out.sort(key=lambda e: (-(e.score or 0.0), e.type, e.key))

    # Findings about assessed entities only (negatives for unrelated sites stay in
    # the raw artifacts and the per-tool counters).
    finding_rows = session.scalars(
        select(FindingRow)
        .where(FindingRow.scan_id == scan.id, FindingRow.entity_id.in_(by_entity.keys()))
        .order_by(FindingRow.observed_at)
    ).all()
    findings = [
        FindingOut(
            id=f.id,
            tool_run_id=f.tool_run_id,
            adapter=f.adapter,
            entity_id=f.entity_id,
            kind=f.kind,
            polarity=f.polarity,
            confidence=f.confidence,
            observed_at=f.observed_at,
            attributes=f.attributes,
            artifact_sha256=f.artifact_sha256,
            artifact_locator=f.artifact_locator,
        )
        for f in finding_rows
    ]

    entities_by_status: dict[str, int] = {}
    for out in entity_out:
        if out.status:
            entities_by_status[out.status] = entities_by_status.get(out.status, 0) + 1
    tools_by_status: dict[str, int] = {}
    for run_out in runs:
        tools_by_status[run_out.status] = tools_by_status.get(run_out.status, 0) + 1

    return Report(
        scan=ScanOut(
            id=scan.id,
            seed=SeedOut(raw=scan.seed_raw, type=scan.seed_type, value=scan.seed_value),
            status=scan.status,
            operator=scan.operator,
            purpose=scan.purpose,
            legal_basis=scan.legal_basis,
            scope=scan.scope_name,
            consent_version=scan.consent_version,
            refusal_reason=scan.refusal_reason,
            created_at=scan.created_at,
            finished_at=scan.finished_at,
            expires_at=scan.expires_at,
        ),
        summary=Summary(
            entities_by_status=entities_by_status,
            tools_by_status=tools_by_status,
            findings_total=len(findings),
        ),
        tool_runs=runs,
        entities=entity_out,
        findings=findings,
        relationships=[
            RelationshipOut(
                src=r.src_entity_id,
                dst=r.dst_entity_id,
                type=r.type,
                confidence=r.confidence,
                attributes=r.attributes,
            )
            for r in relationships
        ],
    )


def json_schema() -> dict[str, Any]:
    return Report.model_json_schema()
