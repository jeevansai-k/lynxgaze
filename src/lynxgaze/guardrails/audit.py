"""Tamper-evident, append-only audit log.

Each event stores ``prev_hash`` (the previous event's hash) and its own ``hash``
over a canonical JSON encoding of its fields. Editing, deleting or reordering any
past event breaks the chain, which :func:`verify_chain` detects. ``prev_hash`` is
unique, so two concurrent writers cannot fork the chain silently: one insert fails
and is retried.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from lynxgaze.domain import utcnow
from lynxgaze.storage.db import Database
from lynxgaze.storage.models import AuditEvent

GENESIS_HASH = "0" * 64
_MAX_APPEND_ATTEMPTS = 5


def _iso(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC).isoformat(timespec="microseconds")


def _canonical(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str, sort_keys=True))


def compute_hash(
    *, ts: datetime, actor: str, action: str, target: str | None, details: Any, prev_hash: str
) -> str:
    payload = {
        "ts": _iso(ts),
        "actor": actor,
        "action": action,
        "target": target,
        "details": _canonical(details),
        "prev_hash": prev_hash,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _last_hash(session: Session) -> str:
    last = session.scalars(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1)).first()
    return last.hash if last else GENESIS_HASH


def append_event(
    session: Session,
    *,
    actor: str,
    action: str,
    target: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append inside the caller's transaction (commits with the caller's change)."""
    ts = utcnow()
    clean = _canonical(details or {})
    prev = _last_hash(session)
    event = AuditEvent(
        ts=ts,
        actor=actor,
        action=action,
        target=target,
        details=clean,
        prev_hash=prev,
        hash=compute_hash(
            ts=ts, actor=actor, action=action, target=target, details=clean, prev_hash=prev
        ),
    )
    session.add(event)
    session.flush()
    return event


class AuditLog:
    def __init__(self, db: Database) -> None:
        self.db = db

    def record(
        self,
        *,
        actor: str,
        action: str,
        target: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> str:
        """Append an event in its own transaction, retrying if another writer won."""
        for attempt in range(_MAX_APPEND_ATTEMPTS):
            try:
                with self.db.session() as session:
                    event = append_event(
                        session, actor=actor, action=action, target=target, details=details
                    )
                    return event.hash
            except IntegrityError:
                if attempt == _MAX_APPEND_ATTEMPTS - 1:
                    raise
        raise AssertionError("unreachable")

    def events(self, limit: int | None = None) -> list[AuditEvent]:
        with self.db.session() as session:
            query = select(AuditEvent).order_by(AuditEvent.seq.desc())
            if limit:
                query = query.limit(limit)
            return list(session.scalars(query))


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    checked: int
    first_bad_seq: int | None = None
    reason: str | None = None


def verify_chain(db: Database) -> ChainVerification:
    prev = GENESIS_HASH
    checked = 0
    with db.session() as session:
        for event in session.scalars(select(AuditEvent).order_by(AuditEvent.seq)):
            if event.prev_hash != prev:
                return ChainVerification(False, checked, event.seq, "prev_hash does not link")
            expected = compute_hash(
                ts=event.ts,
                actor=event.actor,
                action=event.action,
                target=event.target,
                details=event.details,
                prev_hash=event.prev_hash,
            )
            if expected != event.hash:
                return ChainVerification(False, checked, event.seq, "event content was modified")
            prev = event.hash
            checked += 1
    return ChainVerification(True, checked)
