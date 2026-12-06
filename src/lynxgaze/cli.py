"""Command-line interface (`lynx`)."""

from __future__ import annotations

import asyncio
import json
import signal
import sys
import unicodedata
from datetime import date
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any

import typer

from lynxgaze import __version__
from lynxgaze.auth import Accounts, AuthError, Role
from lynxgaze.classify import SeedError, classify, normalize
from lynxgaze.context import AppContext
from lynxgaze.domain import LegalBasis, ScanStatus, SeedType, utcnow
from lynxgaze.engine.breaker import BreakerState
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.guardrails import consent, policy
from lynxgaze.guardrails.audit import append_event, verify_chain
from lynxgaze.guardrails.terms import TERMS_TEXT, TERMS_VERSION
from lynxgaze.reports.model import build_report, json_schema
from lynxgaze.reports.render import PdfUnavailableError, ReportFormat, write_reports
from lynxgaze.storage import repo, retention

app = typer.Typer(
    name="lynx",
    help="Lynx Gaze: one guardrailed workspace for open-source OSINT tools.",
    no_args_is_help=True,
    add_completion=False,
)
audit_app = typer.Typer(help="Inspect and verify the audit log.", no_args_is_help=True)
scope_app = typer.Typer(help="Inspect authorized scopes.", no_args_is_help=True)
user_app = typer.Typer(help="Manage dashboard accounts.", no_args_is_help=True)
app.add_typer(audit_app, name="audit")
app.add_typer(scope_app, name="scope")
app.add_typer(user_app, name="user")

ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config", "-c", help="YAML config file (default: $LYNX_CONFIG, ./lynxgaze.yaml)"
    ),
]
AGREE_PHRASE = "I AGREE"
#: Bidirectional-text controls that can make a terminal show text out of order.
_BIDI_CONTROLS = frozenset("\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def printable(text: object) -> str:
    """Text safe to print to a terminal.

    Tool output (error messages, version strings) and stored values can carry
    escape sequences that rewrite the screen, set the window title or write to
    the clipboard. Control characters other than newline and tab, and
    bidirectional overrides, are shown as escapes instead.
    """
    out = []
    for ch in str(text):
        if ch in "\n\t" or (unicodedata.category(ch) != "Cc" and ch not in _BIDI_CONTROLS):
            out.append(ch)
        else:
            out.append(f"\\u{ord(ch):04x}" if ord(ch) > 0xFF else f"\\x{ord(ch):02x}")
    return "".join(out)


def _echo(message: object = "", **kwargs: Any) -> None:
    typer.echo(printable(message), **kwargs)


def _secho(message: object = "", **kwargs: Any) -> None:
    typer.secho(printable(message), **kwargs)


def _context(config: Path | None) -> AppContext:
    try:
        return AppContext.from_config(config)
    except FileNotFoundError as exc:
        _secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc


def _fail(message: str, code: int = 1) -> typer.Exit:
    _secho(message, fg=typer.colors.RED, err=True)
    return typer.Exit(code)


def _version_callback(value: bool) -> None:
    if value:
        _echo(f"lynxgaze {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    _version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Lynx Gaze command-line interface."""


@app.command()
def init(
    config: ConfigOption = None,
    accept_terms: Annotated[
        bool,
        typer.Option(
            "--accept-terms",
            help="Accept the terms without the interactive prompt (still audited).",
        ),
    ] = False,
    write_config: Annotated[
        Path | None,
        typer.Option(help="Write an example config file to this path and exit."),
    ] = None,
) -> None:
    """Create the data directory and database, and accept the terms of use."""
    if write_config is not None:
        if write_config.exists():
            raise _fail(f"refusing to overwrite existing file: {write_config}")
        example = files("lynxgaze") / "resources" / "lynxgaze.example.yaml"
        write_config.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
        _echo(f"wrote {write_config}")
        return

    ctx = _context(config)
    try:
        _echo(TERMS_TEXT)
        if consent.has_accepted(ctx.db, ctx.operator):
            _echo(f"Terms version {TERMS_VERSION} already accepted by {ctx.operator!r}.")
        else:
            if not accept_terms:
                if not sys.stdin.isatty():
                    raise _fail("not a terminal: re-run with --accept-terms to accept the terms")
                answer = typer.prompt(f"Type '{AGREE_PHRASE}' to accept")
                if answer.strip() != AGREE_PHRASE:
                    raise _fail("terms not accepted; nothing was scanned")
            consent.accept(ctx.db, ctx.operator)
            _secho(f"Terms accepted by {ctx.operator!r}.", fg=typer.colors.GREEN)
        _echo(f"Data directory: {ctx.settings.data_dir.resolve()}")
    finally:
        ctx.close()


@app.command("classify")
def classify_cmd(
    seed: Annotated[str, typer.Argument(help="Value to classify")],
    seed_type: Annotated[
        SeedType | None, typer.Option("--type", "-t", help="Validate as this type instead")
    ] = None,
    region: Annotated[
        str | None, typer.Option(help="Default region for phone numbers without +country, e.g. IN")
    ] = None,
) -> None:
    """Detect the seed type and show the normalized value (no network access)."""
    result: dict[str, object]
    try:
        if seed_type is not None:
            result = {"type": seed_type.value, "value": normalize(seed, seed_type, region).value}
        else:
            c = classify(seed, region)
            result = {
                "type": c.seed.type.value,
                "value": c.seed.value,
                "alternatives": [t.value for t in c.alternatives],
            }
    except SeedError as exc:
        raise _fail(f"invalid seed: {exc}") from exc
    _echo(json.dumps(result, ensure_ascii=False))


@audit_app.command("log")
def audit_log(
    config: ConfigOption = None,
    limit: Annotated[int, typer.Option(help="Number of most recent events")] = 20,
) -> None:
    """Show recent audit events as JSON lines."""
    ctx = _context(config)
    try:
        for event in reversed(ctx.audit.events(limit)):
            _echo(
                json.dumps(
                    {
                        "seq": event.seq,
                        "ts": event.ts.isoformat(),
                        "actor": event.actor,
                        "action": event.action,
                        "target": event.target,
                        "details": event.details,
                        "personal_data": (
                            event.sensitive
                            if event.sensitive is not None
                            else ("[erased]" if event.sensitive_digest else None)
                        ),
                        "hash": event.hash,
                    },
                    ensure_ascii=False,
                )
            )
    finally:
        ctx.close()


@audit_app.command("verify")
def audit_verify(config: ConfigOption = None) -> None:
    """Check that the audit log hash chain is intact."""
    ctx = _context(config)
    try:
        result = verify_chain(ctx.db)
    finally:
        ctx.close()
    if result.ok:
        _secho(
            f"audit chain OK ({result.checked} events, personal data erased from "
            f"{result.redacted} by retention)",
            fg=typer.colors.GREEN,
        )
        return
    raise _fail(f"audit chain BROKEN at event {result.first_bad_seq}: {result.reason}")


@scope_app.command("list")
def scope_list(config: ConfigOption = None) -> None:
    """List configured scopes and whether they are active today."""
    ctx = _context(config)
    try:
        today = date.today()
        active = {s.name for s in policy.active_scopes(ctx.settings.scope, today)}
        _echo(f"enforcement: {ctx.settings.scope.enforcement}")
        for s in ctx.settings.scope.scopes:
            state = "active" if s.name in active else "expired"
            _echo(
                f"- {s.name} [{state}] ref={s.authorization_ref} until={s.valid_until or '-'} "
                f"domains={s.domains} cidrs={[str(c) for c in s.cidrs]} "
                f"email_domains={s.email_domains}"
            )
    finally:
        ctx.close()


@scope_app.command("check")
def scope_check(
    seed: Annotated[str, typer.Argument(help="Seed to check against the scopes")],
    config: ConfigOption = None,
    seed_type: Annotated[SeedType | None, typer.Option("--type", "-t")] = None,
    legal_basis: Annotated[LegalBasis, typer.Option()] = LegalBasis.OWN_ASSETS,
) -> None:
    """Show whether a scan of SEED would be allowed by the scope policy."""
    ctx = _context(config)
    try:
        parsed = normalize(seed, seed_type) if seed_type else classify(seed).seed
        decision = policy.evaluate(
            parsed,
            purpose="scope check only",
            legal_basis=legal_basis,
            settings=ctx.settings.scope,
            today=date.today(),
        )
    except SeedError as exc:
        raise _fail(f"invalid seed: {exc}") from exc
    finally:
        ctx.close()
    _echo(
        json.dumps(
            {
                "seed": parsed.value,
                "type": parsed.type.value,
                "allowed": decision.allowed,
                "scope": decision.scope_name,
                "reason": decision.reason,
                "warning": decision.warning,
            }
        )
    )
    if not decision.allowed:
        raise typer.Exit(1)


# -- M1: scanning and reports ---------------------------------------------------

DEFAULT_FORMATS = "json,graphml,html,pdf"


def _parse_formats(value: str) -> list[ReportFormat]:
    try:
        return [ReportFormat(v.strip().lower()) for v in value.split(",") if v.strip()]
    except ValueError as exc:
        choices = ", ".join(f.value for f in ReportFormat)
        raise _fail(f"unknown report format in {value!r}; choose from {choices}") from exc


def _export(
    ctx: AppContext,
    scan_id: str,
    out: Path | None,
    formats: list[ReportFormat],
    *,
    pdf_optional: bool,
) -> None:
    """Write reports. A missing PDF engine is a warning when PDF was only a default."""
    with ctx.db.session() as session:
        scan = repo.get_scan(session, scan_id)
        if scan is None:
            raise _fail(f"scan not found: {scan_id}")
        report = build_report(session, scan)
        target = out or ctx.settings.reports_dir / scan.id
        try:
            paths = write_reports(report, target, formats)
        except PdfUnavailableError as exc:
            if not pdf_optional:
                raise _fail(str(exc)) from exc
            _secho(f"warning: PDF skipped: {exc}", fg=typer.colors.YELLOW, err=True)
            formats = [f for f in formats if f is not ReportFormat.PDF]
            paths = write_reports(report, target, formats)
        append_event(
            session,
            actor=ctx.operator,
            action="report.export",
            target=scan.id,
            subject_ref=scan.id,
            details={"formats": [f.value for f in formats]},
            sensitive={"paths": [str(p) for p in paths]},
        )
    for p in paths:
        _echo(f"  {p}")


def _auto_purge(ctx: AppContext) -> None:
    if not ctx.settings.retention_auto_purge:
        return
    result = retention.purge_expired(
        ctx.db,
        ctx.artifacts,
        ctx.settings.reports_dir,
        now=utcnow(),
        actor=ctx.operator,
    )
    if result.scans:
        _secho(
            f"retention: deleted {result.scans} expired scan(s) before scanning",
            fg=typer.colors.BLUE,
            err=True,
        )


@app.command()
def scan(
    seed: Annotated[
        str, typer.Argument(help="Username, email, domain, ... (type is auto-detected)")
    ],
    purpose: Annotated[
        str,
        typer.Option(
            "--purpose", "-p", help="Why you are running this scan (recorded in the audit log)"
        ),
    ],
    legal_basis: Annotated[
        LegalBasis, typer.Option("--legal-basis", "-l", help="Lawful basis for processing")
    ],
    config: ConfigOption = None,
    seed_type: Annotated[
        SeedType | None, typer.Option("--type", "-t", help="Skip auto-detection")
    ] = None,
    tool: Annotated[
        list[str] | None, typer.Option("--tool", help="Only run these tools (repeatable)")
    ] = None,
    no_cache: Annotated[
        bool, typer.Option("--no-cache", help="Ignore cached tool results")
    ] = False,
    out: Annotated[Path | None, typer.Option(help="Report directory")] = None,
    formats: Annotated[
        str, typer.Option("--format", "-f", help="Comma-separated: json, graphml, html")
    ] = DEFAULT_FORMATS,
    pivot: Annotated[
        bool,
        typer.Option(
            "--pivot",
            help="Also scan the in-scope domains, hostnames and IPs found (depth 1; "
            "domain and IP seeds only)",
        ),
    ] = False,
) -> None:
    """Run every applicable tool on SEED and write the reports."""
    report_formats = _parse_formats(formats)
    try:
        if seed_type is not None:
            parsed = normalize(seed, seed_type)
        else:
            classification = classify(seed)
            parsed = classification.seed
            if classification.ambiguous:
                alts = ", ".join(t.value for t in classification.alternatives)
                _secho(
                    f"note: treating {seed!r} as {parsed.type.value} (could also be: {alts}); "
                    "use --type to choose",
                    fg=typer.colors.YELLOW,
                    err=True,
                )
    except SeedError as exc:
        raise _fail(f"invalid seed: {exc}") from exc

    ctx = _context(config)
    try:
        _auto_purge(ctx)
        orchestrator = Orchestrator(ctx)
        request = ScanRequest(
            seed=parsed,
            purpose=purpose,
            legal_basis=legal_basis,
            tools=tuple(tool or ()),
            use_cache=not no_cache,
            pivot=pivot,
        )
        try:
            outcome = asyncio.run(orchestrator.scan(request))
        except consent.ConsentRequiredError as exc:
            raise _fail(str(exc)) from exc
        except ValueError as exc:
            raise _fail(str(exc)) from exc

        if outcome.status is ScanStatus.REFUSED:
            raise _fail(f"scan refused: {outcome.refused_reason}", code=3)

        color = (
            typer.colors.GREEN if outcome.status is ScanStatus.COMPLETED else typer.colors.YELLOW
        )
        _secho(f"scan {outcome.scan_id}: {outcome.status.value}", fg=color, bold=True)
        for warning in outcome.warnings:
            _secho(f"warning: {warning}", fg=typer.colors.YELLOW)
        if outcome.not_configured:
            _echo("not run (optional, no API key configured): " + ", ".join(outcome.not_configured))
        for t in outcome.tools:
            cached = " (cached)" if t.cache_hit else ""
            line = f"  {t.adapter:<10} {t.status.value:<8} {t.findings:>5} findings{cached}"
            _echo(line + (f"  {t.error[:160]}" if t.error else ""))
        with ctx.db.session() as session:
            stored = repo.get_scan(session, outcome.scan_id)
            by_status = build_report(session, stored).summary.entities_by_status if stored else {}
        counts = ", ".join(f"{k}: {v}" for k, v in sorted(by_status.items()))
        _echo(f"results: {counts or 'none'}")
        if outcome.children:
            _echo(f"follow-up scans ({len(outcome.children)}, see `lynx report <id>`):")
            with ctx.db.session() as session:
                for child_id in outcome.children:
                    child = repo.get_scan(session, child_id)
                    if child is not None:
                        _echo(f"  {child.id}  {child.status:<18} {child.seed_value}")
        _echo("reports:")
        _export(ctx, outcome.scan_id, out, report_formats, pdf_optional=formats == DEFAULT_FORMATS)
    finally:
        ctx.close()


@app.command()
def tools(
    config: ConfigOption = None,
    reset_breaker: Annotated[
        str | None,
        typer.Option(help="Close the circuit breaker of this tool ('all' for every tool)"),
    ] = None,
) -> None:
    """Show every tool adapter, the seed types it handles, its health and circuit state."""
    ctx = _context(config)
    try:
        orchestrator = Orchestrator(ctx)
        if reset_breaker is not None:
            target = None if reset_breaker == "all" else reset_breaker
            if target is not None and target not in orchestrator.adapters:
                raise _fail(f"unknown tool: {target}")
            orchestrator.breaker.reset(target)
            ctx.audit.record(actor=ctx.operator, action="tools.reset_breaker", target=reset_breaker)
            _echo(f"circuit breaker reset: {reset_breaker}")
        reports = {h.adapter: h for h in asyncio.run(orchestrator.health())}
        breakers = {b.adapter: b for b in orchestrator.breaker.all(utcnow())}
        rows = []
        for name, adapter in orchestrator.adapters.items():
            h = reports[name]
            # Seed types the tool runs on with the current options (not every
            # type it could support, e.g. Shodan domains need domain_lookup).
            seeds = ",".join(sorted(t.value for t in adapter.seed_types if adapter.can_handle(t)))
            b = breakers.get(name)
            circuit = b.state.value if b else BreakerState.CLOSED.value
            version = h.tool_version or "-"
            rows.append(
                (name, h.state.value, version, circuit, seeds, h.detail or adapter.description)
            )
        widths = [max(len(row[i]) for row in rows) for i in range(4)] if rows else [0] * 4
        for name, state, version, circuit, seeds, detail in rows:
            _echo(
                f"{name:<{widths[0]}}  {state:<{widths[1]}}  {version:<{widths[2]}}  "
                f"circuit={circuit:<{widths[3]}}  [{seeds}] {detail}"
            )
    finally:
        ctx.close()


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\n")
    return str(typer.prompt("Password", hide_input=True, confirmation_prompt=True))


def _accounts(ctx: AppContext) -> Accounts:
    return Accounts.from_settings(ctx.db, ctx.settings.web)


PasswordStdin = Annotated[
    bool, typer.Option("--password-stdin", help="Read the password from standard input")
]


@user_app.command("add")
def user_add(
    username: Annotated[str, typer.Argument(help="Lowercase letters, digits, '.', '_', '-'")],
    role: Annotated[Role, typer.Option(help="admin also sees every scan and the audit log")] = (
        Role.ANALYST
    ),
    password_stdin: PasswordStdin = False,
    config: ConfigOption = None,
) -> None:
    """Create a dashboard account."""
    ctx = _context(config)
    try:
        _accounts(ctx).create(username, _read_password(password_stdin), role, actor=ctx.operator)
        _echo(f"created {role.value} {username.strip().lower()}")
    except AuthError as exc:
        raise _fail(str(exc)) from exc
    finally:
        ctx.close()


@user_app.command("list")
def user_list(config: ConfigOption = None) -> None:
    """List dashboard accounts."""
    ctx = _context(config)
    try:
        for user in _accounts(ctx).list():
            state = "disabled" if user.disabled else "active"
            last = user.last_login_at.isoformat(timespec="seconds") if user.last_login_at else "-"
            _echo(f"{user.username:<24} {user.role:<8} {state:<9} last login {last}")
    finally:
        ctx.close()


def _set_disabled(username: str, disabled: bool, config: Path | None) -> None:
    ctx = _context(config)
    try:
        _accounts(ctx).set_disabled(username, disabled, actor=ctx.operator)
        _echo(f"{'disabled' if disabled else 'enabled'} {username}")
    except AuthError as exc:
        raise _fail(str(exc)) from exc
    finally:
        ctx.close()


@user_app.command("disable")
def user_disable(username: str, config: ConfigOption = None) -> None:
    """Block an account and end its sessions."""
    _set_disabled(username, True, config)


@user_app.command("enable")
def user_enable(username: str, config: ConfigOption = None) -> None:
    """Unblock an account."""
    _set_disabled(username, False, config)


@user_app.command("passwd")
def user_passwd(
    username: str, password_stdin: PasswordStdin = False, config: ConfigOption = None
) -> None:
    """Set a new password (ends the account's sessions and lifts a lockout)."""
    ctx = _context(config)
    try:
        _accounts(ctx).set_password(username, _read_password(password_stdin), actor=ctx.operator)
        _echo(f"password changed for {username}")
    except AuthError as exc:
        raise _fail(str(exc)) from exc
    finally:
        ctx.close()


async def _run_worker(ctx: AppContext, *, once: bool) -> None:
    from lynxgaze.worker import Worker

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    try:
        await Worker(ctx).run(stop, once=once)
    finally:
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.remove_signal_handler(sig)


@app.command()
def worker(
    config: ConfigOption = None,
    concurrency: Annotated[
        int | None, typer.Option(min=1, max=32, help="Scans run at the same time")
    ] = None,
    once: Annotated[
        bool, typer.Option("--once", help="Exit when the queue is empty instead of waiting")
    ] = False,
) -> None:
    """Run the scans queued by the web app until stopped (SIGTERM or Ctrl-C)."""
    ctx = _context(config)
    if concurrency is not None:
        ctx.settings.worker = ctx.settings.worker.model_copy(update={"concurrency": concurrency})
    try:
        asyncio.run(_run_worker(ctx, once=once))
    finally:
        ctx.close()


@app.command()
def web(
    config: ConfigOption = None,
    host: Annotated[str | None, typer.Option(help="Address to listen on (web.host)")] = None,
    port: Annotated[int | None, typer.Option(help="Port (web.port)")] = None,
    worker: Annotated[
        bool | None,
        typer.Option(
            "--worker/--no-worker",
            help="Run the scan worker in this process (web.embedded_worker)",
        ),
    ] = None,
) -> None:
    """Serve the web dashboard. Scans it queues need a worker (`lynx worker` or --worker)."""
    import uvicorn

    from lynxgaze.config import load_settings
    from lynxgaze.web import create_app

    settings = load_settings(config)
    updates: dict[str, object] = {}
    if host is not None:
        updates["host"] = host
    if port is not None:
        updates["port"] = port
    if worker is not None:
        updates["embedded_worker"] = worker
    if updates:
        settings.web = settings.web.model_copy(update=updates)
    proxies = settings.web.trusted_proxies
    _echo(f"Lynx Gaze dashboard on http://{settings.web.host}:{settings.web.port}/")
    uvicorn.run(
        create_app(settings),
        host=settings.web.host,
        port=settings.web.port,
        proxy_headers=bool(proxies),
        forwarded_allow_ips=",".join(proxies) if proxies else None,
        server_header=False,
        log_level=settings.log.level.lower(),
    )


@app.command()
def scans(config: ConfigOption = None, limit: Annotated[int, typer.Option()] = 20) -> None:
    """List recent scans."""
    ctx = _context(config)
    try:
        with ctx.db.session() as session:
            for s in repo.recent_scans(session, limit):
                _echo(
                    f"{s.id}  {s.created_at:%Y-%m-%d %H:%M}  {s.status:<18} "
                    f"{s.seed_type}:{s.seed_value}"
                )
    finally:
        ctx.close()


@app.command()
def report(
    scan_id: Annotated[str, typer.Argument(help="Scan id (or a unique prefix)")],
    config: ConfigOption = None,
    out: Annotated[Path | None, typer.Option(help="Report directory")] = None,
    formats: Annotated[str, typer.Option("--format", "-f")] = DEFAULT_FORMATS,
) -> None:
    """Re-export the reports of an earlier scan."""
    report_formats = _parse_formats(formats)
    ctx = _context(config)
    try:
        _export(ctx, scan_id, out, report_formats, pdf_optional=formats == DEFAULT_FORMATS)
    finally:
        ctx.close()


@app.command()
def schema() -> None:
    """Print the JSON Schema of the JSON report."""
    _echo(json.dumps(json_schema(), indent=2, sort_keys=True))


@app.command()
def doctor(
    config: ConfigOption = None,
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output")] = False,
) -> None:
    """Check the installation: config, storage, audit log, sandbox, tools, PDF support."""
    from lynxgaze.doctor import CheckStatus, run_checks

    ctx = _context(config)
    try:
        checks = asyncio.run(run_checks(ctx, config))
    finally:
        ctx.close()
    if as_json:
        _echo(json.dumps([c.__dict__ for c in checks], indent=2))
    else:
        colors = {
            CheckStatus.PASS: typer.colors.GREEN,
            CheckStatus.WARN: typer.colors.YELLOW,
            CheckStatus.FAIL: typer.colors.RED,
        }
        for c in checks:
            _secho(f"{c.status.value:<5}", fg=colors[c.status], nl=False)
            _echo(f" {c.name:<16} {c.detail}")
    if any(c.status is CheckStatus.FAIL for c in checks):
        raise typer.Exit(1)


def _print_deletion(result: retention.DeletionReport) -> None:
    verb = "would delete" if result.dry_run else "deleted"
    _echo(
        f"{verb}: {result.scans} scan(s), {result.tool_runs} tool run(s), "
        f"{result.findings} finding(s)"
    )
    if not result.dry_run:
        _echo(
            f"removed {result.artifacts_deleted} raw file(s) ({result.bytes_freed} bytes), "
            f"{result.entities_deleted} entit(ies), {result.report_dirs_deleted} report folder(s); "
            f"erased personal data from {result.audit_events_redacted} audit event(s)"
        )


@app.command()
def purge(
    config: ConfigOption = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Only show what would go")] = False,
) -> None:
    """Delete every scan whose retention period has ended."""
    ctx = _context(config)
    try:
        result = retention.purge_expired(
            ctx.db,
            ctx.artifacts,
            ctx.settings.reports_dir,
            now=utcnow(),
            actor=ctx.operator,
            dry_run=dry_run,
        )
    finally:
        ctx.close()
    _print_deletion(result)


@app.command()
def forget(
    value: Annotated[str, typer.Argument(help="The username, email, ... to erase")],
    config: ConfigOption = None,
    seed_type: Annotated[SeedType | None, typer.Option("--type", "-t")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Only show what would go")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask for confirmation")] = False,
) -> None:
    """Erase everything stored about VALUE, including every scan that found it.

    Use this for erasure requests. Reports already copied elsewhere are not
    affected. The audit log keeps a record that an erasure happened, not the value.
    """
    try:
        parsed = normalize(value, seed_type) if seed_type else classify(value).seed
    except SeedError as exc:
        raise _fail(f"invalid value: {exc}") from exc
    ctx = _context(config)
    try:
        preview = retention.forget(
            ctx.db,
            ctx.artifacts,
            ctx.settings.reports_dir,
            parsed,
            actor=ctx.operator,
            dry_run=True,
        )
        _print_deletion(preview)
        if dry_run or not preview.scans:
            if not preview.scans:
                _echo(f"nothing stored about {parsed.type.value} {parsed.value!r}")
            return
        if not yes:
            if not sys.stdin.isatty():
                raise _fail("not a terminal: re-run with --yes to confirm the erasure")
            typer.confirm(f"Permanently erase {parsed.type.value} {parsed.value!r}?", abort=True)
        result = retention.forget(
            ctx.db, ctx.artifacts, ctx.settings.reports_dir, parsed, actor=ctx.operator
        )
    finally:
        ctx.close()
    _print_deletion(result)
