"""Dashboard accounts, password hashing, lockout and sessions (M6)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from typer.testing import CliRunner

from lynxgaze.auth import Accounts, AuthError, Role, hash_password, verify_password
from lynxgaze.cli import app
from lynxgaze.context import AppContext
from lynxgaze.domain import utcnow
from lynxgaze.guardrails.audit import verify_chain
from lynxgaze.storage.models import AuditEvent, User, WebSession

PASSWORD = "correct horse battery staple"


@pytest.fixture
def accounts(app_ctx: AppContext) -> Accounts:
    return Accounts(app_ctx.db, max_failures=3, lockout_minutes=10, session_hours=1)


def test_password_hashes_are_salted_and_verified() -> None:
    first, second = hash_password(PASSWORD), hash_password(PASSWORD)
    assert first != second and first.startswith("scrypt$")
    assert PASSWORD not in first
    assert verify_password(PASSWORD, first) and verify_password(PASSWORD, second)
    assert not verify_password("wrong password!!", first)
    assert not verify_password(PASSWORD, "md5$deadbeef")
    assert not verify_password(PASSWORD, "garbage")


def test_account_rules(accounts: Accounts) -> None:
    accounts.create("Alice", PASSWORD, Role.ADMIN, actor="setup")
    with pytest.raises(AuthError, match="already exists"):
        accounts.create("alice", PASSWORD, Role.ANALYST, actor="setup")
    with pytest.raises(AuthError, match="at least 12"):
        accounts.create("bob", "short", Role.ANALYST, actor="setup")
    for bad in ("a", "has space", "<script>", "x" * 65, "-leading"):
        with pytest.raises(AuthError, match="usernames"):
            accounts.create(bad, PASSWORD, Role.ANALYST, actor="setup")
    assert [u.username for u in accounts.list()] == ["alice"]


def test_login_lockout_and_disable(accounts: Accounts, app_ctx: AppContext) -> None:
    accounts.create("alice", PASSWORD, Role.ANALYST, actor="setup")
    assert accounts.authenticate("ALICE ", PASSWORD) is not None
    now = utcnow()
    for _ in range(3):
        assert accounts.authenticate("alice", "wrong password 1", now=now) is None
    # Locked: even the right password is refused until the lockout ends.
    assert accounts.authenticate("alice", PASSWORD, now=now) is None
    assert accounts.authenticate("alice", PASSWORD, now=now + timedelta(minutes=11)) is not None
    accounts.set_disabled("alice", True, actor="admin")
    assert accounts.authenticate("alice", PASSWORD) is None
    accounts.set_disabled("alice", False, actor="admin")
    assert accounts.authenticate("alice", PASSWORD) is not None
    with app_ctx.db.session() as s:
        reasons = [
            e.details.get("reason")
            for e in s.scalars(select(AuditEvent).where(AuditEvent.action == "auth.login_failed"))
        ]
    assert reasons == ["bad_password", "bad_password", "locked_now", "locked", "disabled"]
    assert verify_chain(app_ctx.db).ok


def test_unknown_usernames_are_not_logged(accounts: Accounts, app_ctx: AppContext) -> None:
    assert accounts.authenticate("jane.doe@example.com", PASSWORD) is None
    with app_ctx.db.session() as s:
        events = list(s.scalars(select(AuditEvent)))
    assert [e.details for e in events] == [{"reason": "unknown_user"}]
    assert all("jane" not in f"{e.target} {e.details} {e.sensitive}" for e in events)


def test_sessions(accounts: Accounts, app_ctx: AppContext) -> None:
    user = accounts.create("alice", PASSWORD, Role.ADMIN, actor="setup")
    token = accounts.start_session(user)
    info = accounts.resolve(token)
    assert info is not None and info.username == "alice" and info.is_admin
    assert len(info.csrf_token) >= 40
    with app_ctx.db.session() as s:
        stored = s.scalars(select(WebSession)).one()
    assert stored.id != token and token not in stored.id  # only the hash is stored
    assert accounts.resolve("not-a-token") is None and accounts.resolve(None) is None
    assert accounts.resolve(token, now=utcnow() + timedelta(hours=2)) is None  # expired
    assert accounts.resolve(token) is None  # and deleted

    token = accounts.start_session(user)
    accounts.end_session(token)
    assert accounts.resolve(token) is None

    token = accounts.start_session(user)
    accounts.set_password("alice", "another long password", actor="alice")
    assert accounts.resolve(token) is None  # a password change ends every session

    token = accounts.start_session(user)
    accounts.set_disabled("alice", True, actor="admin")
    assert accounts.resolve(token) is None


def test_user_cli(tmp_path: Path) -> None:
    runner = CliRunner()
    cfg = tmp_path / "lynxgaze.yaml"
    cfg.write_text(f"operator: root\ndata_dir: {tmp_path / 'data'}\n")
    added = runner.invoke(
        app,
        ["user", "add", "Carol", "--role", "admin", "--password-stdin", "-c", str(cfg)],
        input=PASSWORD + "\n",
    )
    assert added.exit_code == 0, added.output
    short = runner.invoke(
        app, ["user", "add", "dave", "--password-stdin", "-c", str(cfg)], input="short\n"
    )
    assert short.exit_code != 0 and "at least 12" in short.output
    assert runner.invoke(app, ["user", "disable", "carol", "-c", str(cfg)]).exit_code == 0
    listed = runner.invoke(app, ["user", "list", "-c", str(cfg)])
    assert "carol" in listed.stdout and "admin" in listed.stdout and "disabled" in listed.stdout
    missing = runner.invoke(app, ["user", "enable", "nobody", "-c", str(cfg)])
    assert missing.exit_code != 0 and "no such user" in missing.output
    ctx = AppContext.from_config(cfg)
    try:
        with ctx.db.session() as s:
            user = s.scalars(select(User)).one()
            assert user.password_hash.startswith("scrypt$") and PASSWORD not in user.password_hash
            actions = list(s.scalars(select(AuditEvent.action).order_by(AuditEvent.seq)))
        assert actions == ["user.create", "user.disable"]
    finally:
        ctx.close()
