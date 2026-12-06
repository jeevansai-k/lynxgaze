"""`lynx doctor`: check that this installation can run scans correctly."""

from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import func, select

from lynxgaze.config import find_config_file
from lynxgaze.context import AppContext
from lynxgaze.domain import HealthState, utcnow
from lynxgaze.engine.breaker import BreakerState
from lynxgaze.engine.orchestrator import Orchestrator
from lynxgaze.guardrails import consent
from lynxgaze.guardrails.audit import verify_chain
from lynxgaze.guardrails.terms import TERMS_VERSION
from lynxgaze.storage.db import alembic_config
from lynxgaze.storage.models import Scan

MIN_FREE_BYTES = 1024**3


class CheckStatus(StrEnum):
    PASS = "PASS"  # noqa: S105 - a check result, not a password
    WARN = "WARN"
    FAIL = "FAIL"


@dataclass(frozen=True)
class Check:
    name: str
    status: CheckStatus
    detail: str


def _config_check(config_path: Path | None) -> Check:
    try:
        found = find_config_file(config_path)
    except FileNotFoundError as exc:
        return Check("config", CheckStatus.FAIL, str(exc))
    return Check("config", CheckStatus.PASS, str(found) if found else "built-in defaults")


def _data_dir_checks(app: AppContext) -> list[Check]:
    data_dir = app.settings.data_dir.resolve()
    checks = []
    try:
        with tempfile.NamedTemporaryFile(dir=data_dir, prefix=".doctor-"):
            pass
        mode = data_dir.stat().st_mode & 0o777
        if mode & 0o077:
            checks.append(
                Check(
                    "data directory",
                    CheckStatus.WARN,
                    f"{data_dir} is writable but other users can access it (mode {mode:o}); "
                    f"run: chmod 700 {data_dir}",
                )
            )
        else:
            checks.append(Check("data directory", CheckStatus.PASS, f"{data_dir} is writable"))
    except OSError as exc:
        checks.append(Check("data directory", CheckStatus.FAIL, f"{data_dir}: {exc}"))
        return checks
    free = shutil.disk_usage(data_dir).free
    status = CheckStatus.PASS if free >= MIN_FREE_BYTES else CheckStatus.WARN
    checks.append(Check("disk space", status, f"{free / 1024**3:.1f} GiB free"))
    return checks


def _database_check(app: AppContext) -> Check:
    try:
        head = ScriptDirectory.from_config(alembic_config(app.db.engine)).get_current_head()
        with app.db.engine.connect() as conn:
            current = MigrationContext.configure(conn).get_current_revision()
    except Exception as exc:  # noqa: BLE001 - report any database problem as a failed check
        return Check("database", CheckStatus.FAIL, f"{type(exc).__name__}: {exc}")
    url = app.db.engine.url.render_as_string(hide_password=True)
    if current != head:
        return Check("database", CheckStatus.FAIL, f"schema {current}, expected {head} ({url})")
    return Check("database", CheckStatus.PASS, f"schema {current} ({url})")


def _audit_check(app: AppContext) -> Check:
    result = verify_chain(app.db)
    if not result.ok:
        return Check(
            "audit log",
            CheckStatus.FAIL,
            f"chain broken at event {result.first_bad_seq}: {result.reason}",
        )
    return Check(
        "audit log",
        CheckStatus.PASS,
        f"{result.checked} events verified ({result.redacted} with personal data erased)",
    )


def _consent_check(app: AppContext) -> Check:
    if consent.has_accepted(app.db, app.operator):
        return Check("terms", CheckStatus.PASS, f"{app.operator!r} accepted {TERMS_VERSION}")
    return Check(
        "terms", CheckStatus.WARN, f"{app.operator!r} must run `lynx init` before scanning"
    )


def _sandbox_check() -> Check:
    if shutil.which("prlimit"):
        return Check(
            "sandbox limits", CheckStatus.PASS, "prlimit found; tool resource limits apply"
        )
    return Check(
        "sandbox limits",
        CheckStatus.WARN,
        "prlimit (util-linux) not found; tools run without memory and file limits",
    )


def _retention_check(app: AppContext) -> Check:
    with app.db.session() as session:
        expired = session.scalar(
            select(func.count()).select_from(Scan).where(Scan.expires_at <= utcnow())
        )
    if expired:
        hint = (
            "purged before the next scan"
            if app.settings.retention_auto_purge
            else "run `lynx purge`"
        )
        return Check(
            "retention", CheckStatus.WARN, f"{expired} expired scan(s) still stored; {hint}"
        )
    return Check(
        "retention",
        CheckStatus.PASS,
        f"no expired scans; retention {app.settings.retention_days} days, "
        f"auto-purge {'on' if app.settings.retention_auto_purge else 'off'}",
    )


def _pdf_check() -> Check:
    try:
        import weasyprint  # noqa: F401
    except (ImportError, OSError) as exc:
        return Check("pdf reports", CheckStatus.WARN, f"unavailable: {exc}")
    return Check("pdf reports", CheckStatus.PASS, "WeasyPrint available")


async def _adapter_checks(app: AppContext) -> list[Check]:
    orchestrator = Orchestrator(app)
    breakers = {b.adapter: b for b in orchestrator.breaker.all(utcnow())}
    checks = []
    for health in await orchestrator.health():
        adapter = orchestrator.adapters[health.adapter]
        name = f"tool {health.adapter}"
        if health.state is HealthState.DISABLED:
            checks.append(Check(name, CheckStatus.PASS, "disabled in config"))
            continue
        if health.state is HealthState.NOT_CONFIGURED:
            checks.append(
                Check(name, CheckStatus.PASS, health.detail or "optional, not configured")
            )
            continue
        if health.state is not HealthState.HEALTHY:
            checks.append(
                Check(name, CheckStatus.FAIL, f"{health.state}: {health.detail or 'no detail'}")
            )
            continue
        detail = f"version {health.tool_version}"
        status = CheckStatus.PASS
        pinned = adapter.pinned_version
        if pinned and health.tool_version != pinned:
            status = CheckStatus.WARN
            detail += f", but Lynx Gaze is tested with {pinned} (see tools/{health.adapter}.in)"
        breaker = breakers.get(health.adapter)
        if breaker and breaker.state is not BreakerState.CLOSED:
            status = CheckStatus.WARN
            detail += (
                f"; circuit {breaker.state} after {breaker.consecutive_failures} failures "
                f"(last error: {(breaker.last_error or '-')[:120]})"
            )
        checks.append(Check(name, status, detail))
    return checks


async def run_checks(app: AppContext, config_path: Path | None = None) -> list[Check]:
    checks = [_config_check(config_path), *_data_dir_checks(app), _database_check(app)]
    checks += [_audit_check(app), _consent_check(app), _retention_check(app)]
    checks += [_sandbox_check(), _pdf_check()]
    checks += await _adapter_checks(app)
    return checks
