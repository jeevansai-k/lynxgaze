"""Tamper-evident, append-only audit log.

Each event stores ``prev_hash`` (the previous event's hash) and its own ``hash``
over a canonical JSON encoding of its fields. Editing, deleting or reordering any
past event breaks the chain, which :func:`verify_chain` detects. ``prev_hash`` is
unique, so two concurrent writers cannot fork the chain silently: one insert fails
and is retried.

Personal data in an event (a scan's seed and purpose) goes in ``sensitive``. The
hash covers only a salted digest of it, so when the scan's retention period ends,
:func:`redact_subjects` can erase the personal data (and the salt, so the digest
cannot be brute-forced) while the rest of the event stays verifiable. While the
data is present, :func:`verify_chain` also checks it against the digest.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from lynxgaze.domain import utcnow
from lynxgaze.storage.db import Database
from lynxgaze.storage.models import AppLock, AuditEvent

GENESIS_HASH = "0" * 64
AUDIT_LOCK = "audit"
_MAX_APPEND_ATTEMPTS = 5


def _iso(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC).isoformat(timespec="microseconds")


def _canonical(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str, sort_keys=True))


def _encode(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sensitive_digest(salt: str, data: Any) -> str:
    return hashlib.sha256(salt.encode() + b"\x00" + _encode(_canonical(data))).hexdigest()


def compute_hash(
    *,
    ts: datetime,
    actor: str,
    action: str,
    target: str | None,
    details: Any,
    prev_hash: str,
    sensitive_digest: str | None = None,
) -> str:
    payload = {
        "ts": _iso(ts),
        "actor": actor,
        "action": action,
        "target": target,
        "details": _canonical(details),
        "prev_hash": prev_hash,
    }
    if sensitive_digest is not None:  # events written before 0.2 have none
        payload["sensitive_digest"] = sensitive_digest
    return hashlib.sha256(_encode(payload)).hexdigest()


def _lock_chain(session: Session) -> None:
    """Hold the chain's lock row until the caller's transaction ends.

    Without it, concurrent writers (web, worker, CLI) read the same last hash and
    all but one fail on the unique ``prev_hash``. The update comes before the
    read, so the read sees every event committed before the lock was taken.
    """
    result = session.execute(
        update(AppLock).where(AppLock.name == AUDIT_LOCK).values(counter=AppLock.counter + 1)
    )
    if getattr(result, "rowcount", 0) == 0:  # created by migration 0004; recreate if missing
        session.add(AppLock(name=AUDIT_LOCK, counter=1))
        session.flush()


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
    sensitive: dict[str, Any] | None = None,
    retain_sensitive: bool = True,
    subject_ref: str | None = None,
) -> AuditEvent:
    """Append inside the caller's transaction (commits with the caller's change).

    ``sensitive`` holds personal data. With ``retain_sensitive=False`` only the
    salted digest is stored, e.g. to record that something was erased without
    keeping what it was.
    """
    ts = utcnow()
    clean = _canonical(details or {})
    salt = digest = None
    stored_sensitive = None
    if sensitive is not None:
        salt = secrets.token_hex(16)
        digest = sensitive_digest(salt, sensitive)
        if retain_sensitive:
            stored_sensitive = _canonical(sensitive)
        else:
            salt = None
    _lock_chain(session)
    prev = _last_hash(session)
    event = AuditEvent(
        ts=ts,
        actor=actor,
        action=action,
        target=target,
        details=clean,
        subject_ref=subject_ref,
        sensitive=stored_sensitive,
        sensitive_salt=salt,
        sensitive_digest=digest,
        redacted_at=None if (sensitive is None or retain_sensitive) else ts,
        prev_hash=prev,
        hash=compute_hash(
            ts=ts,
            actor=actor,
            action=action,
            target=target,
            details=clean,
            prev_hash=prev,
            sensitive_digest=digest,
        ),
    )
    session.add(event)
    session.flush()
    return event


def redact_subjects(session: Session, subject_refs: Iterable[str]) -> int:
    """Erase the personal data of every event about these subjects. Returns a count."""
    refs = list(subject_refs)
    if not refs:
        return 0
    total = 0
    for start in range(0, len(refs), 500):
        chunk = refs[start : start + 500]
        result = session.execute(
            update(AuditEvent)
            .where(
                AuditEvent.subject_ref.in_(chunk),
                AuditEvent.sensitive_digest.is_not(None),
                AuditEvent.redacted_at.is_(None),
            )
            .values(sensitive=None, sensitive_salt=None, redacted_at=utcnow())
            .execution_options(synchronize_session=False)
        )
        total += getattr(result, "rowcount", 0) or 0
    return total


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
        sensitive: dict[str, Any] | None = None,
        subject_ref: str | None = None,
    ) -> str:
        """Append an event in its own transaction, retrying if another writer won."""
        for attempt in range(_MAX_APPEND_ATTEMPTS):
            try:
                with self.db.session() as session:
                    event = append_event(
                        session,
                        actor=actor,
                        action=action,
                        target=target,
                        details=details,
                        sensitive=sensitive,
                        subject_ref=subject_ref,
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
    redacted: int = 0


def verify_chain(db: Database) -> ChainVerification:
    prev = GENESIS_HASH
    checked = redacted = 0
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
                sensitive_digest=event.sensitive_digest,
            )
            if expected != event.hash:
                return ChainVerification(False, checked, event.seq, "event content was modified")
            if event.sensitive is not None:
                if event.sensitive_digest is None or event.sensitive_salt is None:
                    return ChainVerification(
                        False, checked, event.seq, "personal data present without a digest"
                    )
                if (
                    sensitive_digest(event.sensitive_salt, event.sensitive)
                    != event.sensitive_digest
                ):
                    return ChainVerification(
                        False, checked, event.seq, "personal data was modified"
                    )
            elif event.sensitive_digest is not None:
                redacted += 1
            prev = event.hash
            checked += 1
    return ChainVerification(True, checked, redacted=redacted)
