"""Dashboard pages and actions.

Every route except /login and /healthz needs a session. Analysts see their own
scans; admins see every scan and the audit log. Scans of other users answer
404, so their existence is not revealed. Forms carry the session's CSRF token.
"""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.datastructures import FormData, UploadFile

from lynxgaze.auth import SessionInfo
from lynxgaze.classify import SeedError, classify, normalize
from lynxgaze.domain import LegalBasis, ScanStatus, Seed, SeedType, utcnow
from lynxgaze.engine.orchestrator import ScanRequest
from lynxgaze.engine.pivot import PIVOT_SEED_TYPES, PivotError
from lynxgaze.guardrails import consent
from lynxgaze.guardrails.audit import append_event, verify_chain
from lynxgaze.guardrails.terms import TERMS_TEXT, TERMS_VERSION
from lynxgaze.reports.model import Report, build_report
from lynxgaze.reports.render import PdfUnavailableError, to_graphml, to_html, to_json, to_pdf
from lynxgaze.storage import retention
from lynxgaze.storage.models import ArtifactRef, AuditEvent, Scan, ToolRun
from lynxgaze.storage.uploads import save_image
from lynxgaze.web.app import LoginRequiredError, RedirectError, WebState
from lynxgaze.web.security import (
    LOGIN_COOKIE,
    RAW_CSP,
    REPORT_CSP,
    SESSION_COOKIE,
    safe_next,
    secure_cookies,
    tokens_match,
)

router = APIRouter()

#: Rows shown on a scan page; the downloadable reports hold everything.
MAX_ENTITIES_SHOWN = 500
MAX_GRAPH_NODES = 300
MAX_SEED_LENGTH = 512
MAX_PURPOSE_LENGTH = 2000
ACTIVE = {ScanStatus.PENDING, ScanStatus.RUNNING}
#: Image seeds come only from uploads; a typed path must never read server files.
WEB_SEED_TYPES = [t for t in SeedType if t is not SeedType.IMAGE]
MESSAGES = {
    "logged_out": "You are logged out.",
    "password_changed": "Password changed. Please log in again.",
    "cancelled": "The scan was cancelled before it started.",
    "cancel_requested": "Cancel requested: the worker stops the scan within seconds.",
    "not_active": "The scan was not running.",
    "deleted": "The scan and its stored evidence were deleted.",
    "terms_accepted": "Terms accepted.",
}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


# -- helpers ----------------------------------------------------------------------


def state_of(request: Request) -> WebState:
    state: WebState = request.app.state.web
    return state


def current_user(request: Request) -> SessionInfo:
    state = state_of(request)
    info = state.accounts.resolve(request.cookies.get(SESSION_COOKIE))
    if info is None:
        raise LoginRequiredError(request.url.path)
    return info


CurrentUser = Annotated[SessionInfo, Depends(current_user)]


def require_admin(user: CurrentUser) -> SessionInfo:
    if not user.is_admin:
        raise HTTPException(status_code=404, detail="Not found")
    return user


AdminUser = Annotated[SessionInfo, Depends(require_admin)]


def require_consent(request: Request, user: SessionInfo) -> None:
    if not consent.has_accepted(state_of(request).ctx.db, user.username):
        raise RedirectError("/terms")


def render(
    request: Request,
    template: str,
    user: SessionInfo | None,
    status_code: int = 200,
    **context: Any,
) -> Response:
    message = MESSAGES.get(request.query_params.get("msg", ""))
    return state_of(request).templates.TemplateResponse(
        request,
        template,
        {"user": user, "message": message, **context},
        status_code=status_code,
    )


def check_csrf(form: FormData, user: SessionInfo) -> None:
    if not tokens_match(form.get("csrf_token"), user.csrf_token):
        raise HTTPException(status_code=403, detail="The form expired. Reload the page and retry.")


def load_scan(session: Session, scan_id: str, user: SessionInfo) -> Scan:
    scan = session.get(Scan, scan_id) if len(scan_id) == 32 else None
    if scan is None or (not user.is_admin and scan.operator != user.username):
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def _report(request: Request, scan_id: str, user: SessionInfo) -> Report:
    with state_of(request).ctx.db.session() as session:
        return build_report(session, load_scan(session, scan_id, user))


def _audit(
    request: Request,
    user: SessionInfo,
    action: str,
    scan_id: str,
    details: dict[str, Any],
) -> None:
    with state_of(request).ctx.db.session() as session:
        append_event(
            session,
            actor=user.username,
            action=action,
            target=scan_id,
            subject_ref=scan_id,
            details=details,
        )


def _session_cookie(response: Response, request: Request, token: str) -> None:
    settings = state_of(request).ctx.settings.web
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=int(settings.session_hours * 3600),
        httponly=True,
        samesite="strict",
        secure=secure_cookies(request, settings.secure_cookies),
        path="/",
    )


# -- login, logout, terms, account ------------------------------------------------------


def _login_page(request: Request, *, error: str | None = None, status_code: int = 200) -> Response:
    state = state_of(request)
    token = secrets.token_urlsafe(32)
    response = render(
        request,
        "login.html.j2",
        None,
        status_code=status_code,
        csrf_token=token,
        next=safe_next(request.query_params.get("next")),
        error=error,
        no_users=state.accounts.count() == 0,
    )
    response.set_cookie(
        LOGIN_COOKIE,
        token,
        max_age=3600,
        httponly=True,
        samesite="strict",
        secure=secure_cookies(request, state.ctx.settings.web.secure_cookies),
        path="/login",
    )
    return response


@router.get("/login")
def login_form(request: Request) -> Response:
    if state_of(request).accounts.resolve(request.cookies.get(SESSION_COOKIE)):
        return RedirectResponse("/", status_code=303)
    return _login_page(request)


@router.post("/login")
async def login(request: Request) -> Response:
    form = await request.form()
    if not tokens_match(form.get("csrf_token"), request.cookies.get(LOGIN_COOKIE)):
        return await run_in_threadpool(
            _login_page, request, error="The form expired. Please try again.", status_code=400
        )
    state = state_of(request)
    address = request.client.host if request.client else "unknown"
    if state.login_throttle.blocked(address):
        return await run_in_threadpool(
            _login_page,
            request,
            error="Too many failed logins from your address. Try again in 15 minutes.",
            status_code=429,
        )
    user = await run_in_threadpool(
        state.accounts.authenticate, str(form.get("username", "")), str(form.get("password", ""))
    )
    if user is None:
        state.login_throttle.failed(address)
        return await run_in_threadpool(
            _login_page,
            request,
            error="Wrong username or password, or the account is locked or disabled.",
            status_code=401,
        )
    token = await run_in_threadpool(state.accounts.start_session, user)
    response = RedirectResponse(safe_next(form.get("next")), status_code=303)
    _session_cookie(response, request, token)
    response.delete_cookie(LOGIN_COOKIE, path="/login")
    return response


@router.post("/logout")
async def logout(request: Request) -> Response:
    form = await request.form()
    user = await run_in_threadpool(current_user, request)
    check_csrf(form, user)
    await run_in_threadpool(
        state_of(request).accounts.end_session, request.cookies.get(SESSION_COOKIE)
    )
    response = RedirectResponse("/login?msg=logged_out", status_code=303)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@router.get("/terms")
def terms(request: Request, user: CurrentUser) -> Response:
    accepted = consent.has_accepted(state_of(request).ctx.db, user.username)
    return render(
        request,
        "terms.html.j2",
        user,
        terms_text=TERMS_TEXT,
        terms_version=TERMS_VERSION,
        accepted=accepted,
    )


@router.post("/terms")
async def accept_terms(request: Request) -> Response:
    form = await request.form()
    user = await run_in_threadpool(current_user, request)
    check_csrf(form, user)
    if form.get("accept") != "yes":
        raise HTTPException(status_code=400, detail="Tick the box to accept the terms.")
    await run_in_threadpool(consent.accept, state_of(request).ctx.db, user.username)
    return RedirectResponse("/?msg=terms_accepted", status_code=303)


@router.get("/account")
def account(request: Request, user: CurrentUser) -> Response:
    return render(request, "account.html.j2", user, error=None)


@router.post("/account/password")
async def change_password(request: Request) -> Response:
    form = await request.form()
    user = await run_in_threadpool(current_user, request)
    check_csrf(form, user)
    state = state_of(request)
    new, repeat = str(form.get("new_password", "")), str(form.get("repeat_password", ""))
    error = None
    if new != repeat:
        error = "The new passwords do not match."
    elif not await run_in_threadpool(
        state.accounts.authenticate, user.username, str(form.get("current_password", ""))
    ):
        error = "The current password is wrong."
    else:
        from lynxgaze.auth import AuthError

        try:
            await run_in_threadpool(
                state.accounts.set_password, user.username, new, actor=user.username
            )
        except AuthError as exc:
            error = str(exc)
    if error:
        return render(request, "account.html.j2", user, status_code=400, error=error)
    response = RedirectResponse("/login?msg=password_changed", status_code=303)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


# -- scans --------------------------------------------------------------------------


def _visible_scans(session: Session, user: SessionInfo, limit: int = 100) -> list[Scan]:
    query = select(Scan).order_by(Scan.created_at.desc()).limit(limit)
    if not user.is_admin:
        query = query.where(Scan.operator == user.username)
    return list(session.scalars(query))


def _home(
    request: Request,
    user: SessionInfo,
    *,
    error: str | None = None,
    values: dict[str, Any] | None = None,
    status_code: int = 200,
) -> Response:
    state = state_of(request)
    with state.ctx.db.session() as session:
        scans = _visible_scans(session, user)
    tools = [
        {"name": name, "seeds": sorted(t.value for t in a.seed_types if a.can_handle(t))}
        for name, a in state.orchestrator.adapters.items()
        if a.settings.enabled
    ]
    return render(
        request,
        "home.html.j2",
        user,
        status_code=status_code,
        scans=scans,
        tools=tools,
        seed_types=WEB_SEED_TYPES,
        legal_bases=list(LegalBasis),
        pivot_types=sorted(t.value for t in PIVOT_SEED_TYPES),
        max_upload_mb=state.ctx.settings.web.max_upload_mb,
        scopes=state.ctx.settings.scope.scopes,
        error=error,
        values=values or {"use_cache": True},
    )


@router.get("/")
def home(request: Request, user: CurrentUser) -> Response:
    require_consent(request, user)
    return _home(request, user)


def _parse_seed(form: FormData, image: Path | None) -> Seed:
    raw = str(form.get("seed", "")).strip()
    if image is not None:
        return normalize(str(image), SeedType.IMAGE)
    if not raw or len(raw) > MAX_SEED_LENGTH or "\n" in raw or "\x00" in raw:
        raise ValueError(
            f"Enter one seed of at most {MAX_SEED_LENGTH} characters, or upload an image."
        )
    chosen = str(form.get("seed_type", ""))
    try:
        if chosen:
            seed_type = SeedType(chosen)
            if seed_type not in WEB_SEED_TYPES:
                raise ValueError("Upload the image file instead of typing a path.")
            seed = normalize(raw, seed_type)
        else:
            seed = classify(raw, local_files=False).seed
    except SeedError as exc:
        raise ValueError(f"Invalid seed: {exc}") from exc
    if seed.type is SeedType.IMAGE:  # never read a server-side file named in a form
        raise ValueError("Upload the image file instead of typing a path.")
    return seed


def _parse_options(
    form: FormData, known_tools: set[str], *, has_image: bool
) -> tuple[str, LegalBasis, tuple[str, ...]]:
    """Everything but the seed, checked before an upload is saved."""
    if has_image and str(form.get("seed", "")).strip():
        raise ValueError("Give either a seed or an image, not both.")
    purpose = str(form.get("purpose", "")).strip()
    if len(purpose) > MAX_PURPOSE_LENGTH:
        raise ValueError(f"The purpose may be at most {MAX_PURPOSE_LENGTH} characters.")
    try:
        legal_basis = LegalBasis(str(form.get("legal_basis", "")))
    except ValueError as exc:
        raise ValueError("Choose a legal basis.") from exc
    tools = tuple(str(t) for t in form.getlist("tools"))
    unknown = set(tools) - known_tools
    if unknown:
        raise ValueError(f"Unknown tool(s): {', '.join(sorted(unknown))}")
    return purpose, legal_basis, tools


async def _read_upload(form: FormData, limit_mb: float) -> bytes | None:
    upload = form.get("image")
    if not isinstance(upload, UploadFile) or not upload.filename:
        return None
    limit = int(limit_mb * 1024 * 1024)
    data = await upload.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"The image is larger than {limit_mb:g} MB.")
    if not data:
        raise ValueError("The uploaded file is empty.")
    return data


@router.post("/scans")
async def submit_scan(request: Request) -> Response:
    form = await request.form(max_files=1, max_fields=100)
    user = await run_in_threadpool(current_user, request)
    check_csrf(form, user)
    await run_in_threadpool(require_consent, request, user)
    state = state_of(request)
    values = {
        "seed": str(form.get("seed", ""))[:MAX_SEED_LENGTH],
        "seed_type": str(form.get("seed_type", "")),
        "purpose": str(form.get("purpose", ""))[:MAX_PURPOSE_LENGTH],
        "legal_basis": str(form.get("legal_basis", "")),
        "tools": [str(t) for t in form.getlist("tools")],
        "use_cache": form.get("use_cache") == "yes",
        "pivot": form.get("pivot") == "yes",
    }
    try:
        data = await _read_upload(form, state.ctx.settings.web.max_upload_mb)
        purpose, legal_basis, tools = _parse_options(
            form, set(state.orchestrator.adapters), has_image=data is not None
        )
        image = (
            await run_in_threadpool(save_image, state.ctx.settings.uploads_dir, data)
            if data is not None
            else None
        )
        scan_request = ScanRequest(
            seed=_parse_seed(form, image),
            purpose=purpose,
            legal_basis=legal_basis,
            tools=tools,
            use_cache=form.get("use_cache") == "yes",
            operator=user.username,
            pivot=form.get("pivot") == "yes",
        )
        outcome = await run_in_threadpool(state.orchestrator.submit, scan_request)
    except consent.ConsentRequiredError:
        return RedirectResponse("/terms", status_code=303)
    except (ValueError, PivotError) as exc:
        message = str(exc)
        return await run_in_threadpool(
            lambda: _home(request, user, error=message, values=values, status_code=400)
        )
    return RedirectResponse(f"/scans/{outcome.scan_id}", status_code=303)


def _artifacts(session: Session, scan_id: str) -> list[dict[str, Any]]:
    rows = session.execute(
        select(ToolRun.adapter, ArtifactRef.name, ArtifactRef.sha256, ArtifactRef.size)
        .join(ArtifactRef, ArtifactRef.tool_run_id == ToolRun.id)
        .where(ToolRun.scan_id == scan_id)
        .order_by(ToolRun.adapter, ArtifactRef.name)
    )
    return [{"adapter": a, "name": n, "sha256": s, "size": z} for a, n, s, z in rows]


@router.get("/scans/{scan_id}")
def scan_page(request: Request, scan_id: str, user: CurrentUser) -> Response:
    with state_of(request).ctx.db.session() as session:
        scan = load_scan(session, scan_id, user)
        report = build_report(session, scan)
        artifacts = _artifacts(session, scan.id)
        children = list(
            session.scalars(
                select(Scan).where(Scan.parent_scan_id == scan.id).order_by(Scan.created_at)
            )
        )
        parent = session.get(Scan, scan.parent_scan_id) if scan.parent_scan_id else None
    entities = sorted(report.entities, key=lambda e: (-(e.score or 0.0), e.type, e.key))
    findings_by_entity: dict[str, list[Any]] = {}
    for finding in report.findings:
        findings_by_entity.setdefault(finding.entity_id, []).append(finding)
    return render(
        request,
        "scan.html.j2",
        user,
        scan=scan,
        report=report,
        active=ScanStatus(scan.status) in ACTIVE,
        entities=entities[:MAX_ENTITIES_SHOWN],
        hidden_entities=max(0, len(entities) - MAX_ENTITIES_SHOWN),
        findings_by_entity=findings_by_entity,
        artifacts=artifacts,
        children=children,
        parent=parent if parent and (user.is_admin or parent.operator == user.username) else None,
        to_json=lambda value: json.dumps(value, indent=2, sort_keys=True, default=str),
    )


@router.get("/scans/{scan_id}/status")
def scan_status(request: Request, scan_id: str, user: CurrentUser) -> Response:
    with state_of(request).ctx.db.session() as session:
        scan = load_scan(session, scan_id, user)
        tools = list(
            session.execute(
                select(ToolRun.adapter, ToolRun.status).where(ToolRun.scan_id == scan.id)
            )
        )
        return JSONResponse(
            {
                "status": scan.status,
                "active": ScanStatus(scan.status) in ACTIVE,
                "tools": [{"adapter": a, "status": s} for a, s in tools],
            }
        )


@router.post("/scans/{scan_id}/cancel")
async def cancel_scan(request: Request, scan_id: str) -> Response:
    form = await request.form()
    user = await run_in_threadpool(current_user, request)
    check_csrf(form, user)
    state = state_of(request)

    def cancel() -> str:
        with state.ctx.db.session() as session:
            load_scan(session, scan_id, user)
        return state.queue.cancel(scan_id, actor=user.username)

    result = await run_in_threadpool(cancel)
    return RedirectResponse(f"/scans/{scan_id}?msg={result}", status_code=303)


@router.post("/scans/{scan_id}/delete")
async def delete_scan(request: Request, scan_id: str) -> Response:
    form = await request.form()
    user = await run_in_threadpool(current_user, request)
    check_csrf(form, user)
    state = state_of(request)

    def delete() -> None:
        with state.ctx.db.session() as session:
            scan = load_scan(session, scan_id, user)
            if ScanStatus(scan.status) in ACTIVE:
                raise HTTPException(status_code=409, detail="Cancel the scan before deleting it.")
            report = retention.delete_scans(
                session,
                [scan.id],
                artifacts=state.ctx.artifacts,
                reports_dir=state.ctx.settings.reports_dir,
            )
            append_event(
                session,
                actor=user.username,
                action="scan.delete",
                target=scan_id,
                details=report.counts(),
            )

    await run_in_threadpool(delete)
    return RedirectResponse("/?msg=deleted", status_code=303)


@router.get("/scans/{scan_id}/graph.json")
def scan_graph(request: Request, scan_id: str, user: CurrentUser) -> Response:
    report = _report(request, scan_id, user)
    ranked = sorted(report.entities, key=lambda e: (-(e.score or 0.0), e.type, e.key))
    shown = {e.id for e in ranked[:MAX_GRAPH_NODES]}
    nodes = [
        {
            "data": {
                "id": e.id,
                "label": e.display[:80],
                "type": e.type,
                "status": e.status or "",
                "score": round(e.score or 0.0, 3),
                "sources": e.sources,
            }
        }
        for e in ranked
        if e.id in shown
    ]
    edges = [
        {"data": {"id": f"r{i}", "source": r.src, "target": r.dst, "type": r.type}}
        for i, r in enumerate(report.relationships)
        if r.src in shown and r.dst in shown
    ]
    return JSONResponse(
        {"nodes": nodes, "edges": edges, "truncated": max(0, len(ranked) - len(shown))}
    )


_DOWNLOADS = {
    "json": ("application/json", to_json),
    "graphml": ("application/graphml+xml", to_graphml),
    "html": ("text/html; charset=utf-8", to_html),
    "pdf": ("application/pdf", to_pdf),
}


@router.get("/scans/{scan_id}/report.{fmt}")
def download_report(request: Request, scan_id: str, fmt: str, user: CurrentUser) -> Response:
    if fmt not in _DOWNLOADS:
        raise HTTPException(status_code=404, detail="Unknown report format")
    report = _report(request, scan_id, user)
    media_type, renderer = _DOWNLOADS[fmt]
    try:
        body = renderer(report)
    except PdfUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    _audit(request, user, "report.download", scan_id, {"format": fmt})
    filename = f"lynxgaze-{scan_id[:12]}.{fmt}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if fmt == "html":  # viewable in the browser, but sandboxed
        headers = {
            "Content-Disposition": f'inline; filename="{filename}"',
            "Content-Security-Policy": REPORT_CSP,
        }
    return Response(body, media_type=media_type, headers=headers)


@router.get("/scans/{scan_id}/artifacts/{sha256}")
def raw_artifact(request: Request, scan_id: str, sha256: str, user: CurrentUser) -> Response:
    if not _SHA256.fullmatch(sha256):
        raise HTTPException(status_code=404, detail="Not found")
    state = state_of(request)
    with state.ctx.db.session() as session:
        scan = load_scan(session, scan_id, user)
        name = session.scalar(
            select(ArtifactRef.name)
            .join(ToolRun, ToolRun.id == ArtifactRef.tool_run_id)
            .where(ToolRun.scan_id == scan.id, ArtifactRef.sha256 == sha256)
            .limit(1)
        )
    if name is None or not state.ctx.artifacts.exists(sha256):
        raise HTTPException(status_code=404, detail="Not found")
    _audit(request, user, "artifact.view", scan_id, {"sha256": sha256})
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:100] or "output"
    disposition = "attachment" if request.query_params.get("download") else "inline"
    return Response(
        state.ctx.artifacts.get(sha256),
        media_type="text/plain; charset=utf-8",  # never the stored type: no HTML rendering
        headers={
            "Content-Disposition": f'{disposition}; filename="{safe_name}.txt"',
            "Content-Security-Policy": RAW_CSP,
        },
    )


# -- tools and audit --------------------------------------------------------------------


@router.get("/tools")
async def tools(request: Request) -> Response:
    user = await run_in_threadpool(current_user, request)
    state = state_of(request)
    health = {h.adapter: h for h in await state.tool_health()}
    rows = [
        {
            "name": name,
            "description": adapter.description,
            "seeds": sorted(t.value for t in adapter.seed_types if adapter.can_handle(t)),
            "health": health.get(name),
        }
        for name, adapter in state.orchestrator.adapters.items()
    ]
    counts = await run_in_threadpool(state.queue.counts)
    return render(request, "tools.html.j2", user, tools=rows, queue=counts)


@router.get("/audit")
def audit(request: Request, user: AdminUser) -> Response:
    state = state_of(request)
    with state.ctx.db.session() as session:
        events = list(
            session.scalars(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(200))
        )
        total = int(session.scalar(select(func.count()).select_from(AuditEvent)) or 0)
    return render(
        request,
        "audit.html.j2",
        user,
        events=events,
        total=total,
        chain=verify_chain(state.ctx.db),
        now=utcnow(),
        to_json=lambda value: json.dumps(value, sort_keys=True, default=str),
    )
