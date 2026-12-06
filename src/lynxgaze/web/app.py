"""The web dashboard application (FastAPI, server-rendered Jinja2 pages).

Scans submitted here are queued; a worker (``lynx worker``, or the embedded one
with ``web.embedded_worker``) runs them. Each request acts as the logged-in
user: their consent, their scans, their name in the audit log.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, PackageLoader, StrictUndefined

from lynxgaze import __version__
from lynxgaze.adapters.base import Adapter
from lynxgaze.auth import Accounts, AuthError, Role
from lynxgaze.config import Settings, get_secret
from lynxgaze.context import AppContext
from lynxgaze.domain import HealthReport
from lynxgaze.engine.orchestrator import Orchestrator
from lynxgaze.engine.queue import JobQueue
from lynxgaze.log import get_logger
from lynxgaze.reports.render import is_web_url
from lynxgaze.web.security import LoginThrottle, SecurityMiddleware, safe_next
from lynxgaze.worker import Worker

log = get_logger(__name__)

#: Seconds a tool health check result is reused (checks start tool processes).
HEALTH_CACHE_SECONDS = 60.0


class LoginRequiredError(Exception):
    def __init__(self, next_path: str) -> None:
        super().__init__(next_path)
        self.next_path = next_path


class RedirectError(Exception):
    """Raised by checks that send the browser elsewhere (e.g. to accept the terms)."""

    def __init__(self, location: str) -> None:
        super().__init__(location)
        self.location = location


@dataclass
class WebState:
    ctx: AppContext
    accounts: Accounts
    orchestrator: Orchestrator
    queue: JobQueue
    templates: Jinja2Templates
    login_throttle: LoginThrottle = field(default_factory=LoginThrottle)
    health: tuple[float, list[HealthReport]] | None = None
    health_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def tool_health(self) -> list[HealthReport]:
        async with self.health_lock:
            now = time.monotonic()
            if self.health is None or now - self.health[0] > HEALTH_CACHE_SECONDS:
                self.health = (now, await self.orchestrator.health())
            return self.health[1]


def _when(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else "-"


def _templates() -> Jinja2Templates:
    env = Environment(
        loader=PackageLoader("lynxgaze.web", "templates"),
        autoescape=True,  # every template; tool output is hostile input
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["when"] = _when
    env.tests["web_url"] = is_web_url
    env.globals["version"] = __version__
    env.globals["static"] = lambda path: f"/static/{path}?v={__version__}"
    return Jinja2Templates(env=env)


def _bootstrap_admin(settings: Settings, accounts: Accounts) -> None:
    """Create the first admin from LYNX_SECRET_ADMIN_PASSWORD when no user exists."""
    password = get_secret("ADMIN_PASSWORD")
    if not password or accounts.count() > 0:
        return
    try:
        accounts.create(settings.web.bootstrap_admin, password, Role.ADMIN, actor="bootstrap")
    except AuthError as exc:
        log.error("web.bootstrap_admin_failed", error=str(exc))
        return
    log.warning(
        "web.bootstrap_admin_created",
        username=settings.web.bootstrap_admin,
        advice="change the password in the dashboard and remove LYNX_SECRET_ADMIN_PASSWORD",
    )


def create_app(settings: Settings, *, adapters: dict[str, Adapter] | None = None) -> FastAPI:
    """Build the dashboard. ``adapters`` replaces the configured tools (tests)."""
    from lynxgaze.web import views

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        ctx = AppContext.create(settings)
        orchestrator = Orchestrator(ctx, adapters)
        accounts = Accounts.from_settings(ctx.db, settings.web)
        _bootstrap_admin(settings, accounts)
        app.state.web = WebState(
            ctx=ctx,
            accounts=accounts,
            orchestrator=orchestrator,
            queue=JobQueue(ctx.db),
            templates=_templates(),
        )
        stop = asyncio.Event()
        worker: asyncio.Task[None] | None = None
        if settings.web.embedded_worker:
            worker = asyncio.create_task(Worker(ctx, orchestrator).run(stop))
        log.info("web.start", embedded_worker=settings.web.embedded_worker)
        try:
            yield
        finally:
            stop.set()
            if worker is not None:
                await worker
            ctx.close()

    app = FastAPI(
        title="Lynx Gaze",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(
        SecurityMiddleware,
        upload_bytes=int((settings.web.max_upload_mb + 1) * 1024 * 1024),
    )
    app.mount("/static", StaticFiles(packages=[("lynxgaze.web", "static")]), name="static")
    app.include_router(views.router)

    @app.exception_handler(LoginRequiredError)
    async def _login_required(request: Request, exc: LoginRequiredError) -> Response:
        if request.url.path.endswith(".json") or request.url.path.endswith("/status"):
            return JSONResponse({"error": "login required"}, status_code=401)
        return RedirectResponse(f"/login?next={safe_next(exc.next_path)}", status_code=303)

    @app.exception_handler(RedirectError)
    async def _redirect(request: Request, exc: RedirectError) -> Response:
        return RedirectResponse(exc.location, status_code=303)

    @app.exception_handler(HTTPException)
    async def _http_error(request: Request, exc: HTTPException) -> Response:
        state: WebState = request.app.state.web
        return state.templates.TemplateResponse(
            request,
            "error.html.j2",
            {"user": None, "message": None, "status": exc.status_code, "detail": exc.detail},
            status_code=exc.status_code,
        )

    @app.get("/healthz", include_in_schema=False)
    def healthz(request: Request) -> Response:
        state: WebState = request.app.state.web
        from sqlalchemy import text

        with state.ctx.db.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return HTMLResponse("ok", media_type="text/plain")

    return app
