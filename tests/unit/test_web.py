"""Web dashboard: login, consent, scans through the queue, access control and
escaping of hostile tool output (M6)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from sqlalchemy import select

from lynxgaze.auth import Role
from lynxgaze.config import Settings, WorkerSettings
from lynxgaze.domain import SeedType, utcnow
from lynxgaze.storage.models import AuditEvent, Scan, User
from lynxgaze.web import create_app
from lynxgaze.web.app import WebState
from lynxgaze.web.security import CSP, RAW_CSP, REPORT_CSP
from lynxgaze.worker import Worker

from ..fakes import TAGGED_JPEG, XSS, FakeAdapter, hostile_findings

PASSWORD = "a long enough test password"
STATIC = Path(__file__).resolve().parents[2] / "src" / "lynxgaze" / "web" / "static"


@dataclass
class Web:
    client: TestClient
    state: WebState
    adapter: FakeAdapter

    def run_worker(self) -> None:
        asyncio.run(Worker(self.state.ctx, self.state.orchestrator).run(once=True))


@pytest.fixture
def web(settings: Settings) -> Iterator[Web]:
    settings.worker = WorkerSettings(
        poll_seconds=0.05, heartbeat_seconds=0.05, stale_after_seconds=1
    )
    adapter = FakeAdapter("fake", findings=hostile_findings())
    app = create_app(settings, adapters={"fake": adapter})
    with TestClient(app, follow_redirects=False) as client:
        state: WebState = app.state.web
        state.accounts.create("alice", PASSWORD, Role.ANALYST, actor="setup")
        state.accounts.create("bob", PASSWORD, Role.ANALYST, actor="setup")
        state.accounts.create("root", PASSWORD, Role.ADMIN, actor="setup")
        yield Web(client, state, adapter)


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "no CSRF token on the page"
    return match.group(1)


def _login(web: Web, username: str, *, accept_terms: bool = True) -> str:
    web.client.cookies.clear()
    page = web.client.get("/login")
    response = web.client.post(
        "/login",
        data={"username": username, "password": PASSWORD, "csrf_token": _csrf(page.text)},
    )
    assert response.status_code == 303, response.text
    if accept_terms:
        terms = web.client.get("/terms")
        if "I have read these terms" in terms.text:
            accepted = web.client.post(
                "/terms", data={"csrf_token": _csrf(terms.text), "accept": "yes"}
            )
            assert accepted.status_code == 303
    return _csrf(web.client.get("/account").text)


def _submit(web: Web, csrf: str, seed: str = "mozilla", **fields: str) -> str:
    data = {
        "csrf_token": csrf,
        "seed": seed,
        "purpose": "checking my own accounts",
        "legal_basis": "self_lookup",
        "use_cache": "yes",
        **fields,
    }
    response = web.client.post("/scans", data=data)
    assert response.status_code == 303, response.text
    match = re.fullmatch(r"/scans/([0-9a-f]{32})", response.headers["location"])
    assert match
    return match.group(1)


# -- login, headers, consent ------------------------------------------------------------


def test_pages_need_a_session(web: Web) -> None:
    home = web.client.get("/")
    assert home.status_code == 303 and home.headers["location"] == "/login?next=/"
    assert web.client.get("/scans/" + "0" * 32 + "/status").status_code == 401
    assert web.client.get("/audit").status_code == 303
    health = web.client.get("/healthz")
    assert health.status_code == 200 and health.text == "ok"


def test_security_headers(web: Web) -> None:
    page = web.client.get("/login")
    assert page.headers["content-security-policy"] == CSP
    assert "script-src 'self'" in CSP and "unsafe" not in CSP
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["x-frame-options"] == "DENY"
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["referrer-policy"] == "same-origin"
    assert "server" not in page.headers or "uvicorn" not in page.headers["server"]
    static = web.client.get("/static/app.js")
    assert static.status_code == 200 and static.headers["cache-control"] == "max-age=3600"
    assert web.client.get("/docs").status_code == 404  # no API explorer


def test_login_logout_and_terms(web: Web) -> None:
    page = web.client.get("/login")
    token = _csrf(page.text)
    bad = web.client.post(
        "/login", data={"username": "alice", "password": "wrong password!", "csrf_token": token}
    )
    assert bad.status_code == 401 and "Wrong username or password" in bad.text
    assert "lynx_session" not in web.client.cookies
    no_token = web.client.post("/login", data={"username": "alice", "password": PASSWORD})
    assert no_token.status_code == 400

    page = web.client.get("/login?next=//evil.example/steal")
    ok = web.client.post(
        "/login",
        data={
            "username": "alice",
            "password": PASSWORD,
            "csrf_token": _csrf(page.text),
            "next": "//evil.example/steal",
        },
    )
    assert ok.status_code == 303 and ok.headers["location"] == "/"  # no open redirect
    cookie = ok.headers["set-cookie"]
    assert "lynx_session=" in cookie and "HttpOnly" in cookie and "SameSite=strict" in cookie

    home = web.client.get("/")
    assert home.status_code == 303 and home.headers["location"] == "/terms"
    terms = web.client.get("/terms")
    no_csrf = web.client.post("/terms", data={"accept": "yes"})
    assert no_csrf.status_code == 403
    accepted = web.client.post("/terms", data={"csrf_token": _csrf(terms.text), "accept": "yes"})
    assert accepted.status_code == 303
    home = web.client.get("/")
    assert home.status_code == 200 and "New scan" in home.text

    logout = web.client.post("/logout", data={"csrf_token": _csrf(home.text)})
    assert logout.status_code == 303
    assert web.client.get("/").status_code == 303


def test_cross_origin_posts_are_refused(web: Web) -> None:
    csrf = _login(web, "alice")
    response = web.client.post(
        "/scans",
        data={"csrf_token": csrf, "seed": "mozilla", "purpose": "x" * 20, "legal_basis": "other"},
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403 and "cross-origin" in response.text
    wrong_token = web.client.post(
        "/scans",
        data={"csrf_token": "nope", "seed": "mozilla", "purpose": "x" * 20, "legal_basis": "other"},
    )
    assert wrong_token.status_code == 403


# -- scans ----------------------------------------------------------------------------


def test_scan_is_queued_run_by_the_worker_and_shown(web: Web) -> None:
    csrf = _login(web, "alice")
    scan_id = _submit(web, csrf)
    page = web.client.get(f"/scans/{scan_id}")
    assert page.status_code == 200 and "pending" in page.text and "Cancel scan" in page.text
    assert web.client.get(f"/scans/{scan_id}/status").json()["active"] is True
    assert web.adapter.calls == 0  # the web process only queues

    web.run_worker()
    status = web.client.get(f"/scans/{scan_id}/status").json()
    assert status == {
        "status": "completed",
        "active": False,
        "tools": [{"adapter": "fake", "status": "ok"}],
    }
    page = web.client.get(f"/scans/{scan_id}")
    assert "Raw tool output" in page.text and "Delete" in page.text

    report = web.client.get(f"/scans/{scan_id}/report.json")
    assert report.status_code == 200 and "attachment" in report.headers["content-disposition"]
    assert json.loads(report.text)["scan"]["id"] == scan_id
    html = web.client.get(f"/scans/{scan_id}/report.html")
    assert html.headers["content-security-policy"] == REPORT_CSP
    graphml = web.client.get(f"/scans/{scan_id}/report.graphml")
    assert graphml.status_code == 200 and "<graphml" in graphml.text
    assert web.client.get(f"/scans/{scan_id}/report.exe").status_code == 404
    graph = web.client.get(f"/scans/{scan_id}/graph.json").json()
    assert len(graph["nodes"]) >= 3

    sha = re.search(r"/artifacts/([0-9a-f]{64})", page.text)
    assert sha
    raw = web.client.get(f"/scans/{scan_id}/artifacts/{sha.group(1)}")
    assert raw.status_code == 200 and raw.headers["content-type"] == "text/plain; charset=utf-8"
    assert raw.headers["content-security-policy"] == RAW_CSP
    assert web.client.get(f"/scans/{scan_id}/artifacts/{'f' * 64}").status_code == 404
    assert web.client.get(f"/scans/{scan_id}/artifacts/..%2F..%2Fetc").status_code == 404

    with web.state.ctx.db.session() as s:
        actions = set(s.scalars(select(AuditEvent.action).where(AuditEvent.subject_ref == scan_id)))
        scan = s.get(Scan, scan_id)
        assert scan is not None and scan.operator == "alice"  # the web user, not the OS user
    assert {
        "scan.queued",
        "scan.start",
        "scan.finish",
        "report.download",
        "artifact.view",
    } <= actions


def test_hostile_tool_output_is_escaped(web: Web) -> None:
    csrf = _login(web, "alice")
    scan_id = _submit(web, csrf)
    web.run_worker()
    page = web.client.get(f"/scans/{scan_id}").text
    assert XSS not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert 'href="javascript:' not in page  # only http(s) URLs become links
    assert "<img src=x" not in page and "&lt;img src=x onerror=" in page
    assert "<b>bold</b>" not in page
    assert 'href="https://example.com/&lt;b&gt;bold&lt;/b&gt;"' in page
    assert "<script>" not in page.replace(
        '<script src="/static/vendor/cytoscape.min.js', ""
    ).replace('<script src="/static/app.js', "")
    graph = web.client.get(f"/scans/{scan_id}/graph.json")
    assert graph.headers["content-type"] == "application/json"  # data, rendered as text by JS


def test_users_see_only_their_own_scans(web: Web) -> None:
    csrf = _login(web, "alice")
    scan_id = _submit(web, csrf)
    _login(web, "bob")
    for path in ("", "/status", "/report.json", "/graph.json"):
        assert web.client.get(f"/scans/{scan_id}{path}").status_code == 404
    home = web.client.get("/")
    assert scan_id not in home.text and "Your scans" in home.text
    assert web.client.get("/audit").status_code == 404
    bob_csrf = _csrf(home.text)
    assert (
        web.client.post(f"/scans/{scan_id}/cancel", data={"csrf_token": bob_csrf}).status_code
        == 404
    )
    assert (
        web.client.post(f"/scans/{scan_id}/delete", data={"csrf_token": bob_csrf}).status_code
        == 404
    )

    _login(web, "root")
    assert web.client.get(f"/scans/{scan_id}").status_code == 200
    home = web.client.get("/")
    assert scan_id in home.text and "All scans" in home.text and "alice" in home.text
    audit = web.client.get("/audit")
    assert audit.status_code == 200 and "Hash chain intact" in audit.text
    assert "checking my own accounts" not in audit.text  # purposes stay out of the page


def test_bad_input_and_server_paths_are_refused(web: Web, tmp_path: Path) -> None:
    csrf = _login(web, "alice")
    base = {"csrf_token": csrf, "purpose": "checking my own accounts", "legal_basis": "other"}
    image = tmp_path / "photo.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    for fields in (
        {"seed": str(image)},  # auto-detect must not read server files
        {"seed": "/etc/passwd", "seed_type": "image"},
        {"seed": ""},
        {"seed": "a\nb"},
        {"seed": "mozilla", "tools": "nope"},
        {"seed": "mozilla", "legal_basis": "because"},
        {"seed": "mozilla", "pivot": "yes"},
    ):
        response = web.client.post("/scans", data={**base, **fields})
        assert response.status_code == 400, fields
        assert 'class="error"' in response.text
    short = web.client.post("/scans", data={**base, "seed": "mozilla", "purpose": "x"})
    assert short.status_code == 303  # recorded, then refused by the policy, with the reason shown
    page = web.client.get(short.headers["location"])
    assert "Refused:" in page.text
    with web.state.ctx.db.session() as s:
        assert all(scan.seed_type != "image" for scan in s.scalars(select(Scan)))


def test_cancel_and_delete(web: Web) -> None:
    csrf = _login(web, "alice")
    scan_id = _submit(web, csrf)
    busy = web.client.post(f"/scans/{scan_id}/delete", data={"csrf_token": csrf})
    assert busy.status_code == 409
    cancelled = web.client.post(f"/scans/{scan_id}/cancel", data={"csrf_token": csrf})
    assert cancelled.headers["location"] == f"/scans/{scan_id}?msg=cancelled"
    web.run_worker()
    assert web.adapter.calls == 0
    assert web.client.get(f"/scans/{scan_id}/status").json()["status"] == "cancelled"
    deleted = web.client.post(f"/scans/{scan_id}/delete", data={"csrf_token": csrf})
    assert deleted.headers["location"] == "/?msg=deleted"
    assert web.client.get(f"/scans/{scan_id}").status_code == 404
    with web.state.ctx.db.session() as s:
        assert s.get(Scan, scan_id) is None
        assert s.scalars(select(AuditEvent).where(AuditEvent.action == "scan.delete")).one()


def test_password_change_ends_the_session(web: Web) -> None:
    csrf = _login(web, "alice")
    mismatch = web.client.post(
        "/account/password",
        data={
            "csrf_token": csrf,
            "current_password": PASSWORD,
            "new_password": "new long password 1",
            "repeat_password": "new long password 2",
        },
    )
    assert mismatch.status_code == 400 and "do not match" in mismatch.text
    changed = web.client.post(
        "/account/password",
        data={
            "csrf_token": csrf,
            "current_password": PASSWORD,
            "new_password": "new long password 1",
            "repeat_password": "new long password 1",
        },
    )
    assert changed.headers["location"] == "/login?msg=password_changed"
    assert web.client.get("/").status_code == 303


def test_tools_page(web: Web) -> None:
    _login(web, "alice")
    page = web.client.get("/tools")
    assert page.status_code == 200 and "fake" in page.text and "healthy" in page.text


def test_embedded_worker_runs_scans(settings: Settings) -> None:
    settings.worker = WorkerSettings(
        poll_seconds=0.05, heartbeat_seconds=0.05, stale_after_seconds=1
    )
    settings.web = settings.web.model_copy(update={"embedded_worker": True})
    app = create_app(settings, adapters={"fake": FakeAdapter("fake")})
    with TestClient(app, follow_redirects=False) as client:
        state: WebState = app.state.web
        state.accounts.create("alice", PASSWORD, Role.ANALYST, actor="setup")
        csrf = _login(Web(client, state, FakeAdapter("unused")), "alice")
        scan_id = _submit(Web(client, state, FakeAdapter("unused")), csrf)
        for _ in range(200):
            if not client.get(f"/scans/{scan_id}/status").json()["active"]:
                break
            asyncio.run(asyncio.sleep(0.05))
        assert client.get(f"/scans/{scan_id}/status").json()["status"] == "completed"


def test_first_admin_from_the_environment(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LYNX_SECRET_ADMIN_PASSWORD", PASSWORD)
    app = create_app(settings, adapters={})
    with TestClient(app) as _client:
        state: WebState = app.state.web
        with state.ctx.db.session() as s:
            user = s.scalars(select(User)).one()
        assert user.username == "admin" and user.role == "admin"
    with TestClient(create_app(settings, adapters={})) as _client:  # only when no user exists
        assert state.accounts.count() == 1


def test_vendored_files_match_their_lock() -> None:
    lock = json.loads((STATIC / "vendor" / "vendor.lock.json").read_text())
    for name, entry in lock.items():
        if name.startswith("_"):
            continue
        data = (STATIC / "vendor" / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry["sha256"], name
        assert (STATIC / "vendor" / entry["license_file"]).is_file()


def test_templates_have_no_inline_script_or_style() -> None:
    templates = Path(__file__).resolve().parents[2] / "src" / "lynxgaze" / "web" / "templates"
    for path in templates.glob("*.j2"):
        text = path.read_text()
        assert "<style" not in text and " style=" not in text, path.name
        assert not re.search(r"<script(?![^>]*\bsrc=)", text), path.name
        assert not re.search(r"<[^>]*\son[a-z]+\s*=", text), path.name  # no event handlers
        assert "|safe" not in text, path.name


# -- image uploads (M7) -----------------------------------------------------------------


@pytest.fixture
def image_web(settings: Settings) -> Iterator[Web]:
    settings.worker = WorkerSettings(
        poll_seconds=0.05, heartbeat_seconds=0.05, stale_after_seconds=1
    )
    settings.web = settings.web.model_copy(update={"max_upload_mb": 0.05})
    adapter = FakeAdapter("imgfake")
    adapter.seed_types = frozenset({SeedType.IMAGE})  # type: ignore[misc]
    app = create_app(settings, adapters={"imgfake": adapter})
    with TestClient(app, follow_redirects=False) as client:
        state: WebState = app.state.web
        state.accounts.create("alice", PASSWORD, Role.ANALYST, actor="setup")
        yield Web(client, state, adapter)


def _upload(web: Web, csrf: str, content: bytes, **fields: str) -> Response:
    return web.client.post(
        "/scans",
        data={
            "csrf_token": csrf,
            "purpose": "provenance of a published photo",
            "legal_basis": "research_journalism",
            **fields,
        },
        files={"image": ("holiday photo.jpg", content, "image/jpeg")},
    )


def test_uploaded_image_is_scanned_and_deleted_with_its_scan(image_web: Web) -> None:
    csrf = _login(image_web, "alice")
    jpeg = TAGGED_JPEG.read_bytes()
    first = _upload(image_web, csrf, jpeg)
    assert first.status_code == 303, first.text
    scan_id = first.headers["location"].rsplit("/", 1)[1]
    uploads = image_web.state.ctx.settings.uploads_dir
    stored = uploads / f"{hashlib.sha256(jpeg).hexdigest()}.jpg"
    assert stored.is_file() and stored.stat().st_mode & 0o777 == 0o440
    assert stored.read_bytes() == jpeg  # the client's file name is not used
    with image_web.state.ctx.db.session() as s:
        scan = s.get(Scan, scan_id)
        assert scan is not None and scan.seed_type == "image"
        assert scan.seed_value == str(stored.resolve())
    second = _upload(image_web, csrf, jpeg)  # same content, same file
    assert sorted(p.name for p in uploads.iterdir()) == [stored.name]

    image_web.run_worker()
    assert image_web.adapter.calls == 2
    assert image_web.client.get(f"/scans/{scan_id}/status").json()["status"] == "completed"
    image_web.client.post(f"/scans/{scan_id}/delete", data={"csrf_token": csrf})
    assert stored.is_file()  # the second scan still uses it
    second_id = second.headers["location"].rsplit("/", 1)[1]
    image_web.client.post(f"/scans/{second_id}/delete", data={"csrf_token": csrf})
    assert not stored.exists()


def test_bad_uploads_are_refused(image_web: Web) -> None:
    csrf = _login(image_web, "alice")
    not_image = _upload(image_web, csrf, b"<?php system($_GET['x']); ?>")
    assert not_image.status_code == 400 and "not a supported image" in not_image.text
    both = _upload(image_web, csrf, TAGGED_JPEG.read_bytes(), seed="mozilla")
    assert both.status_code == 400 and "either a seed or an image" in both.text
    big = b"\xff\xd8\xff" + b"\x00" * 60_000  # over max_upload_mb (0.05 MB)
    too_big = _upload(image_web, csrf, big)
    assert too_big.status_code == 400 and "larger than 0.05 MB" in too_big.text
    huge = _upload(image_web, csrf, b"\xff\xd8\xff" + b"\x00" * 1_200_000)
    assert huge.status_code == 413  # refused before the body is read
    uploads = image_web.state.ctx.settings.uploads_dir
    assert not uploads.exists() or not any(uploads.iterdir())


def test_purge_sweeps_uploads_no_scan_uses(settings: Settings) -> None:
    import os
    import time

    from lynxgaze.context import AppContext
    from lynxgaze.storage import retention

    ctx = AppContext.create(settings)
    try:
        settings.uploads_dir.mkdir(parents=True)
        old = settings.uploads_dir / ("a" * 64 + ".jpg")
        fresh = settings.uploads_dir / ("b" * 64 + ".jpg")
        for path in (old, fresh):
            path.write_bytes(b"\xff\xd8\xff")
        past = time.time() - 2 * 24 * 3600
        os.utime(old, (past, past))
        report = retention.purge_expired(
            ctx.db, ctx.artifacts, settings.reports_dir, now=utcnow(), actor="t"
        )
        assert report.uploads_deleted == 1
        assert not old.exists() and fresh.exists()  # a scan may be about to use it
    finally:
        ctx.close()


# -- hardening from the security assessment ------------------------------------------


def test_form_bodies_are_capped_except_the_scan_form(web: Web) -> None:
    csrf = _login(web, "alice")
    big = {"csrf_token": csrf, "padding": "x" * 100_000}
    assert web.client.post("/login", data=big).status_code == 413
    assert web.client.post("/terms", data=big).status_code == 413
    scan = web.client.post("/scans", data=big)  # may carry an image: larger limit
    assert scan.status_code == 400


def test_failed_logins_are_throttled_per_address(web: Web) -> None:
    from lynxgaze.web.security import LoginThrottle

    web.state.login_throttle = LoginThrottle(max_failures=3)
    for _ in range(3):
        page = web.client.get("/login")
        bad = web.client.post(
            "/login",
            data={
                "username": "bob",
                "password": "not the password",
                "csrf_token": _csrf(page.text),
            },
        )
        assert bad.status_code == 401
    page = web.client.get("/login")
    right = web.client.post(
        "/login", data={"username": "alice", "password": PASSWORD, "csrf_token": _csrf(page.text)}
    )
    assert right.status_code == 429 and "Too many failed logins" in right.text


def test_login_throttle_window() -> None:
    from lynxgaze.web.security import LoginThrottle

    throttle = LoginThrottle(max_failures=2, window_seconds=60)
    throttle.failed("10.0.0.1", now=0)
    throttle.failed("10.0.0.1", now=1)
    assert throttle.blocked("10.0.0.1", now=2)
    assert not throttle.blocked("10.0.0.2", now=2)
    assert not throttle.blocked("10.0.0.1", now=62)  # the failures have aged out


@pytest.mark.parametrize(
    "value",
    [
        "//evil.example",
        "/\\evil.example",
        "/\t/evil.example",
        "/a b",
        "/x\r\nSet-Cookie: a=b",
        "https://evil.example",
    ],
)
def test_unsafe_next_values_go_home(value: str) -> None:
    from lynxgaze.web.security import safe_next

    assert safe_next(value) == "/"
    assert safe_next("/scans/" + "a" * 32) == "/scans/" + "a" * 32
