"""Record that an operator accepted the current terms of use."""

from __future__ import annotations

from sqlalchemy import select

from lynxgaze.guardrails.audit import append_event
from lynxgaze.guardrails.terms import TERMS_SHA256, TERMS_VERSION
from lynxgaze.storage.db import Database
from lynxgaze.storage.models import ConsentRecord


class ConsentRequiredError(PermissionError):
    def __init__(self, operator: str) -> None:
        super().__init__(
            f"operator {operator!r} has not accepted the current terms "
            f"(version {TERMS_VERSION}); run `lynx init` first"
        )


def has_accepted(db: Database, operator: str) -> bool:
    with db.session() as session:
        record = session.scalars(
            select(ConsentRecord).where(
                ConsentRecord.operator == operator,
                ConsentRecord.terms_version == TERMS_VERSION,
                ConsentRecord.terms_sha256 == TERMS_SHA256,
            )
        ).first()
        return record is not None


def accept(db: Database, operator: str) -> None:
    if has_accepted(db, operator):
        return
    with db.session() as session:
        session.add(
            ConsentRecord(operator=operator, terms_version=TERMS_VERSION, terms_sha256=TERMS_SHA256)
        )
        append_event(
            session,
            actor=operator,
            action="consent.accept",
            target=TERMS_VERSION,
            details={"terms_sha256": TERMS_SHA256},
        )


def require(db: Database, operator: str) -> None:
    if not has_accepted(db, operator):
        raise ConsentRequiredError(operator)
