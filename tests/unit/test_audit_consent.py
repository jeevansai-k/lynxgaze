from __future__ import annotations

from sqlalchemy import text, update

from lynxgaze.context import AppContext
from lynxgaze.guardrails import consent
from lynxgaze.guardrails.audit import GENESIS_HASH, append_event, redact_subjects, verify_chain
from lynxgaze.storage.models import AuditEvent


def test_chain_links_and_verifies(app_ctx: AppContext) -> None:
    h1 = app_ctx.audit.record(actor="a", action="scan.start", target="alice", details={"n": 1})
    h2 = app_ctx.audit.record(actor="a", action="scan.finish", target="alice")
    events = list(reversed(app_ctx.audit.events()))
    assert events[0].prev_hash == GENESIS_HASH
    assert events[1].prev_hash == h1
    assert events[1].hash == h2
    assert verify_chain(app_ctx.db).ok


def test_modified_event_is_detected(app_ctx: AppContext) -> None:
    for i in range(3):
        app_ctx.audit.record(actor="a", action="scan.start", target=f"t{i}")
    with app_ctx.db.engine.begin() as conn:
        conn.execute(text("UPDATE audit_event SET target='forged' WHERE seq=2"))
    result = verify_chain(app_ctx.db)
    assert not result.ok
    assert result.first_bad_seq == 2


def test_deleted_event_is_detected(app_ctx: AppContext) -> None:
    for i in range(3):
        app_ctx.audit.record(actor="a", action="scan.start", target=f"t{i}")
    with app_ctx.db.engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_event WHERE seq=2"))
    result = verify_chain(app_ctx.db)
    assert not result.ok
    assert result.first_bad_seq == 3


def test_consent_is_recorded_once_and_audited(app_ctx: AppContext) -> None:
    assert not consent.has_accepted(app_ctx.db, "tester")
    consent.accept(app_ctx.db, "tester")
    consent.accept(app_ctx.db, "tester")
    assert consent.has_accepted(app_ctx.db, "tester")
    actions = [e.action for e in app_ctx.audit.events()]
    assert actions.count("consent.accept") == 1
    assert verify_chain(app_ctx.db).ok


def test_audit_personal_data_is_verified_and_redactable(app_ctx: AppContext) -> None:
    with app_ctx.db.session() as s:
        append_event(s, actor="a", action="old.format", target="t")  # pre-0.2 style event
        append_event(s, actor="a", action="scan.start", subject_ref="s1", sensitive={"seed": "x"})
    assert verify_chain(app_ctx.db).ok

    with app_ctx.db.engine.begin() as conn:  # tamper with the personal data
        conn.execute(
            update(AuditEvent).where(AuditEvent.subject_ref == "s1").values(sensitive={"seed": "y"})
        )
    result = verify_chain(app_ctx.db)
    assert not result.ok and result.reason == "personal data was modified"

    with app_ctx.db.session() as s:
        assert redact_subjects(s, ["s1"]) == 1
        assert redact_subjects(s, ["s1"]) == 0  # idempotent
    after = verify_chain(app_ctx.db)
    assert after.ok and after.redacted == 1
