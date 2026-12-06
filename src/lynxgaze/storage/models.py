"""Relational schema (SQLAlchemy 2.0). Works on SQLite and PostgreSQL."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, ClassVar

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from lynxgaze.domain import utcnow


class UTCDateTime(TypeDecorator[datetime]):
    """Timezone-aware UTC datetimes on every backend (SQLite drops tzinfo)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetimes are not stored; use timezone-aware UTC values")
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def new_id() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    type_annotation_map: ClassVar[dict[Any, Any]] = {
        dict[str, Any]: JSON,
        list[Any]: JSON,
        datetime: UTCDateTime,
    }


class Scan(Base):
    __tablename__ = "scan"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    seed_raw: Mapped[str] = mapped_column(Text)
    seed_type: Mapped[str] = mapped_column(String(32))
    seed_value: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), index=True)
    operator: Mapped[str] = mapped_column(String(255))
    purpose: Mapped[str] = mapped_column(Text)
    legal_basis: Mapped[str] = mapped_column(String(64))
    scope_name: Mapped[str | None] = mapped_column(String(255))
    consent_version: Mapped[str] = mapped_column(String(32))
    refusal_reason: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    # Set on follow-up scans of in-scope infrastructure (depth 1). A plain id,
    # not a foreign key: retention deletes parents and children independently.
    parent_scan_id: Mapped[str | None] = mapped_column(String(32), index=True)

    tool_runs: Mapped[list[ToolRun]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="ToolRun.started_at"
    )


class Job(Base):
    """A scan waiting for, or being run by, a worker.

    Workers claim the oldest queued job with ``SELECT ... FOR UPDATE SKIP
    LOCKED`` (PostgreSQL) and a conditional update, so each job runs once.
    """

    __tablename__ = "job"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scan.id", ondelete="CASCADE"), unique=True, index=True
    )
    status: Mapped[str] = mapped_column(String(16), index=True)
    # Run options that are not stored on the scan: tools, use_cache, pivot.
    options: Mapped[dict[str, Any]] = mapped_column(default=dict)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    worker: Mapped[str | None] = mapped_column(String(255))
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    claimed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    heartbeat_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class User(Base):
    """A dashboard account (``lynx user``). Passwords are stored as scrypt hashes."""

    __tablename__ = "app_user"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    password_changed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class WebSession(Base):
    """A login session. ``id`` is the SHA-256 of the browser's random token."""

    __tablename__ = "web_session"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"), index=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)


class ToolRun(Base):
    __tablename__ = "tool_run"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"), index=True)
    adapter: Mapped[str] = mapped_column(String(64))
    tool_version: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(32))
    error: Mapped[str | None] = mapped_column(Text)
    command: Mapped[list[Any]] = mapped_column(default=list)
    exit_code: Mapped[int | None] = mapped_column(Integer)
    stats: Mapped[dict[str, Any]] = mapped_column(default=dict)
    cache_key: Mapped[str | None] = mapped_column(String(64), index=True)
    cached_from: Mapped[str | None] = mapped_column(String(32))
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    scan: Mapped[Scan] = relationship(back_populates="tool_runs")
    artifacts: Mapped[list[ArtifactRef]] = relationship(
        back_populates="tool_run", cascade="all, delete-orphan"
    )
    findings: Mapped[list[FindingRow]] = relationship(
        back_populates="tool_run", cascade="all, delete-orphan"
    )


class ArtifactRef(Base):
    """Link from a tool run to a raw artifact stored on disk by sha256."""

    __tablename__ = "artifact_ref"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tool_run_id: Mapped[str] = mapped_column(
        ForeignKey("tool_run.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size: Mapped[int] = mapped_column(Integer)
    media_type: Mapped[str] = mapped_column(String(128))

    tool_run: Mapped[ToolRun] = relationship(back_populates="artifacts")


class Entity(Base):
    __tablename__ = "entity"
    __table_args__ = (UniqueConstraint("type", "key", name="uq_entity_type_key"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    type: Mapped[str] = mapped_column(String(32))
    key: Mapped[str] = mapped_column(Text)
    display: Mapped[str] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class FindingRow(Base):
    __tablename__ = "finding"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"), index=True)
    tool_run_id: Mapped[str] = mapped_column(
        ForeignKey("tool_run.id", ondelete="CASCADE"), index=True
    )
    entity_id: Mapped[str] = mapped_column(ForeignKey("entity.id"), index=True)
    adapter: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(64))
    polarity: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[float] = mapped_column(Float)
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    artifact_sha256: Mapped[str | None] = mapped_column(String(64))
    artifact_locator: Mapped[str | None] = mapped_column(Text)

    tool_run: Mapped[ToolRun] = relationship(back_populates="findings")
    entity: Mapped[Entity] = relationship()


class Assessment(Base):
    """Engine verdict for one entity within one scan (score + status)."""

    __tablename__ = "assessment"
    __table_args__ = (UniqueConstraint("scan_id", "entity_id", name="uq_assessment"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"), index=True)
    entity_id: Mapped[str] = mapped_column(ForeignKey("entity.id"))
    score: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(32))
    sources: Mapped[list[Any]] = mapped_column(default=list)
    contradicted_by: Mapped[list[Any]] = mapped_column(default=list)

    entity: Mapped[Entity] = relationship()


class RelationshipRow(Base):
    __tablename__ = "relationship"
    __table_args__ = (Index("ix_relationship_scan", "scan_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"))
    src_entity_id: Mapped[str] = mapped_column(ForeignKey("entity.id"))
    dst_entity_id: Mapped[str] = mapped_column(ForeignKey("entity.id"))
    type: Mapped[str] = mapped_column(String(64))
    confidence: Mapped[float] = mapped_column(Float)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)


class CacheEntry(Base):
    __tablename__ = "cache_entry"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    tool_run_id: Mapped[str] = mapped_column(ForeignKey("tool_run.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)


class ConsentRecord(Base):
    __tablename__ = "consent"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    operator: Mapped[str] = mapped_column(String(255), index=True)
    terms_version: Mapped[str] = mapped_column(String(32))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    accepted_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class AuditEvent(Base):
    """Append-only audit log. Each row commits to the previous row's hash.

    Personal data (the seed, the stated purpose) is kept in ``sensitive``, outside
    the hashed payload. The hash covers ``sensitive_digest`` = sha256(salt + data)
    instead, so retention can erase ``sensitive`` and ``sensitive_salt`` later
    without breaking the chain; everything else stays tamper-evident.
    """

    __tablename__ = "audit_event"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    actor: Mapped[str] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    # Id of the record the event is about (e.g. a scan id), for redaction.
    subject_ref: Mapped[str | None] = mapped_column(String(64), index=True)
    sensitive: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    sensitive_salt: Mapped[str | None] = mapped_column(String(64))
    sensitive_digest: Mapped[str | None] = mapped_column(String(64))
    redacted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    prev_hash: Mapped[str] = mapped_column(String(64), unique=True)
    hash: Mapped[str] = mapped_column(String(64), unique=True)


class ApiUsage(Base):
    """Requests sent to a paid or quota-limited API, per adapter and UTC day."""

    __tablename__ = "api_usage"

    adapter: Mapped[str] = mapped_column(String(64), primary_key=True)
    day: Mapped[str] = mapped_column(String(10), primary_key=True)  # YYYY-MM-DD (UTC)
    requests: Mapped[int] = mapped_column(Integer, default=0)


class AppLock(Base):
    """Named rows that writers update first to serialize a critical section.

    Updating the row takes a write lock on SQLite and a row lock on PostgreSQL,
    held until the transaction ends, so the same code works on both.
    """

    __tablename__ = "app_lock"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    counter: Mapped[int] = mapped_column(Integer, default=0)


class AdapterState(Base):
    """Circuit-breaker state per adapter, shared by every scan."""

    __tablename__ = "adapter_state"

    adapter: Mapped[str] = mapped_column(String(64), primary_key=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    opened_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_status: Mapped[str | None] = mapped_column(String(32))
    last_error: Mapped[str | None] = mapped_column(Text)
    last_failure_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_success_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
