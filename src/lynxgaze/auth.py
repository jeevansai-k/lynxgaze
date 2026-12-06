"""Local user accounts and login sessions for the web dashboard.

* Passwords are hashed with scrypt (standard library) and a random salt, and
  compared in constant time. They must be 12 to 1024 characters long.
* After ``max_failures`` wrong passwords in a row an account is locked for
  ``lockout_minutes``. Unknown usernames take as long to reject as known ones.
* A login creates a server-side session: the browser holds a random token,
  the database only its SHA-256, so a leaked database cannot be replayed.
  Sessions expire, and disabling a user or changing a password ends them all.
* Each session has its own CSRF token for forms.

Roles: ``analyst`` sees and runs their own scans; ``admin`` also sees every
scan and the audit log. Accounts are managed with ``lynx user``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from lynxgaze.config import WebSettings
from lynxgaze.domain import utcnow
from lynxgaze.guardrails.audit import append_event
from lynxgaze.storage.db import Database
from lynxgaze.storage.models import User, WebSession

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,63}$")
MIN_PASSWORD = 12
MAX_PASSWORD = 1024
# scrypt cost: 2^15 x 8 x 128 bytes = 32 MiB per hash, about 0.1 s.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**15, 8, 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024


class Role(StrEnum):
    ANALYST = "analyst"
    ADMIN = "admin"


class AuthError(ValueError):
    pass


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(
            password.encode(),
            salt=base64.b64decode(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            maxmem=_SCRYPT_MAXMEM,
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


# Verified against when the username does not exist, so both cases take as long.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def check_username(username: str) -> str:
    name = username.strip().lower()
    if not USERNAME_RE.fullmatch(name):
        raise AuthError("usernames are 2-64 characters: lowercase letters, digits, '.', '_' or '-'")
    return name


def check_password(password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise AuthError(f"passwords must be at least {MIN_PASSWORD} characters")
    if len(password) > MAX_PASSWORD:
        raise AuthError(f"passwords must be at most {MAX_PASSWORD} characters")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class SessionInfo:
    """A logged-in user, as the web app sees it."""

    user_id: str
    username: str
    role: Role
    session_id: str
    csrf_token: str

    @property
    def is_admin(self) -> bool:
        return self.role is Role.ADMIN


class Accounts:
    @classmethod
    def from_settings(cls, db: Database, web: WebSettings) -> Accounts:
        return cls(
            db,
            max_failures=web.login_max_failures,
            lockout_minutes=web.login_lockout_minutes,
            session_hours=web.session_hours,
        )

    def __init__(
        self,
        db: Database,
        *,
        max_failures: int = 5,
        lockout_minutes: float = 15,
        session_hours: float = 12,
    ) -> None:
        self.db = db
        self.max_failures = max_failures
        self.lockout = timedelta(minutes=lockout_minutes)
        self.session_lifetime = timedelta(hours=session_hours)

    # -- accounts -------------------------------------------------------------

    def count(self) -> int:
        with self.db.session() as session:
            return int(session.scalar(select(func.count()).select_from(User)) or 0)

    def list(self) -> list[User]:
        with self.db.session() as session:
            return list(session.scalars(select(User).order_by(User.username)))

    def create(self, username: str, password: str, role: Role, *, actor: str) -> User:
        name = check_username(username)
        check_password(password)
        with self.db.session() as session:
            if session.scalar(select(User.id).where(User.username == name)):
                raise AuthError(f"user {name!r} already exists")
            user = User(username=name, password_hash=hash_password(password), role=str(role))
            session.add(user)
            session.flush()
            append_event(
                session, actor=actor, action="user.create", target=name, details={"role": role}
            )
            return user

    def set_password(self, username: str, password: str, *, actor: str) -> None:
        check_password(password)
        with self.db.session() as session:
            user = self._get(session, username)
            user.password_hash = hash_password(password)
            user.password_changed_at = utcnow()
            user.failed_logins = 0
            user.locked_until = None
            session.execute(delete(WebSession).where(WebSession.user_id == user.id))
            append_event(session, actor=actor, action="user.password", target=user.username)

    def set_disabled(self, username: str, disabled: bool, *, actor: str) -> None:
        with self.db.session() as session:
            user = self._get(session, username)
            user.disabled = disabled
            if disabled:
                session.execute(delete(WebSession).where(WebSession.user_id == user.id))
            append_event(
                session,
                actor=actor,
                action="user.disable" if disabled else "user.enable",
                target=user.username,
            )

    @staticmethod
    def _get(session: Session, username: str) -> User:
        user = session.scalars(select(User).where(User.username == username.lower())).first()
        if user is None:
            raise AuthError(f"no such user: {username}")
        return user

    # -- login ----------------------------------------------------------------

    def authenticate(
        self, username: str, password: str, *, now: datetime | None = None
    ) -> User | None:
        """The user if the password is right and the account usable, else None."""
        now = now or utcnow()
        name = username.strip().lower()
        with self.db.session() as session:
            user = session.scalars(select(User).where(User.username == name)).first()
            if user is None or len(password) > MAX_PASSWORD:
                verify_password(password[:MAX_PASSWORD], _DUMMY_HASH)
                # The typed name is not logged: it may be someone's email address.
                append_event(
                    session,
                    actor="anonymous",
                    action="auth.login_failed",
                    details={"reason": "unknown_user" if user is None else "too_long"},
                )
                return None
            locked = user.locked_until is not None and user.locked_until > now
            ok = verify_password(password, user.password_hash)
            if ok and not locked and not user.disabled:
                user.failed_logins = 0
                user.locked_until = None
                user.last_login_at = now
                append_event(session, actor=user.username, action="auth.login")
                return user
            reason = "disabled" if user.disabled else "locked" if locked else "bad_password"
            if not ok:
                user.failed_logins += 1
                if user.failed_logins >= self.max_failures:
                    user.locked_until = now + self.lockout
                    user.failed_logins = 0
                    reason = "locked_now"
            append_event(
                session,
                actor="anonymous",
                action="auth.login_failed",
                target=user.username,
                details={"reason": reason},
            )
            return None

    # -- sessions -------------------------------------------------------------

    def start_session(self, user: User, *, now: datetime | None = None) -> str:
        """Create a session and return the token for the browser cookie."""
        now = now or utcnow()
        token = secrets.token_urlsafe(32)
        with self.db.session() as session:
            session.add(
                WebSession(
                    id=_token_hash(token),
                    user_id=user.id,
                    csrf_token=secrets.token_urlsafe(32),
                    created_at=now,
                    last_seen_at=now,
                    expires_at=now + self.session_lifetime,
                )
            )
            session.execute(  # tidy up this user's expired sessions
                delete(WebSession).where(
                    WebSession.user_id == user.id, WebSession.expires_at <= now
                )
            )
        return token

    def resolve(self, token: str | None, *, now: datetime | None = None) -> SessionInfo | None:
        if not token or len(token) > 256:
            return None
        now = now or utcnow()
        with self.db.session() as session:
            row = session.execute(
                select(WebSession, User)
                .join(User, User.id == WebSession.user_id)
                .where(WebSession.id == _token_hash(token))
            ).first()
            if row is None:
                return None
            web_session, user = row
            if web_session.expires_at <= now or user.disabled:
                session.delete(web_session)
                return None
            if now - web_session.last_seen_at > timedelta(minutes=1):
                session.execute(
                    update(WebSession)
                    .where(WebSession.id == web_session.id)
                    .values(last_seen_at=now)
                )
            return SessionInfo(
                user_id=user.id,
                username=user.username,
                role=Role(user.role),
                session_id=web_session.id,
                csrf_token=web_session.csrf_token,
            )

    def end_session(self, token: str | None) -> None:
        if not token:
            return
        with self.db.session() as session:
            row = session.get(WebSession, _token_hash(token))
            if row is not None:
                user = session.get(User, row.user_id)
                session.delete(row)
                append_event(
                    session, actor=user.username if user else "unknown", action="auth.logout"
                )
