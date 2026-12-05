"""Command-line interface (`lynx`)."""

from __future__ import annotations

import json
import sys
from datetime import date
from importlib.resources import files
from pathlib import Path
from typing import Annotated

import typer

from lynxgaze import __version__
from lynxgaze.classify import SeedError, classify, normalize
from lynxgaze.context import AppContext
from lynxgaze.domain import LegalBasis, SeedType
from lynxgaze.guardrails import consent, policy
from lynxgaze.guardrails.audit import verify_chain
from lynxgaze.guardrails.terms import TERMS_TEXT, TERMS_VERSION

app = typer.Typer(
    name="lynx",
    help="Lynx Gaze: one guardrailed workspace for open-source OSINT tools.",
    no_args_is_help=True,
    add_completion=False,
)
audit_app = typer.Typer(help="Inspect and verify the audit log.", no_args_is_help=True)
scope_app = typer.Typer(help="Inspect authorized scopes.", no_args_is_help=True)
app.add_typer(audit_app, name="audit")
app.add_typer(scope_app, name="scope")

ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config", "-c", help="YAML config file (default: $LYNX_CONFIG, ./lynxgaze.yaml)"
    ),
]
AGREE_PHRASE = "I AGREE"


def _context(config: Path | None) -> AppContext:
    try:
        return AppContext.from_config(config)
    except FileNotFoundError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc


def _fail(message: str, code: int = 1) -> typer.Exit:
    typer.secho(message, fg=typer.colors.RED, err=True)
    return typer.Exit(code)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"lynxgaze {__version__}")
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
        typer.echo(f"wrote {write_config}")
        return

    ctx = _context(config)
    try:
        typer.echo(TERMS_TEXT)
        if consent.has_accepted(ctx.db, ctx.operator):
            typer.echo(f"Terms version {TERMS_VERSION} already accepted by {ctx.operator!r}.")
        else:
            if not accept_terms:
                if not sys.stdin.isatty():
                    raise _fail("not a terminal: re-run with --accept-terms to accept the terms")
                answer = typer.prompt(f"Type '{AGREE_PHRASE}' to accept")
                if answer.strip() != AGREE_PHRASE:
                    raise _fail("terms not accepted; nothing was scanned")
            consent.accept(ctx.db, ctx.operator)
            typer.secho(f"Terms accepted by {ctx.operator!r}.", fg=typer.colors.GREEN)
        typer.echo(f"Data directory: {ctx.settings.data_dir.resolve()}")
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
    typer.echo(json.dumps(result, ensure_ascii=False))


@audit_app.command("log")
def audit_log(
    config: ConfigOption = None,
    limit: Annotated[int, typer.Option(help="Number of most recent events")] = 20,
) -> None:
    """Show recent audit events as JSON lines."""
    ctx = _context(config)
    try:
        for event in reversed(ctx.audit.events(limit)):
            typer.echo(
                json.dumps(
                    {
                        "seq": event.seq,
                        "ts": event.ts.isoformat(),
                        "actor": event.actor,
                        "action": event.action,
                        "target": event.target,
                        "details": event.details,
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
        typer.secho(f"audit chain OK ({result.checked} events)", fg=typer.colors.GREEN)
        return
    raise _fail(f"audit chain BROKEN at event {result.first_bad_seq}: {result.reason}")


@scope_app.command("list")
def scope_list(config: ConfigOption = None) -> None:
    """List configured scopes and whether they are active today."""
    ctx = _context(config)
    try:
        today = date.today()
        active = {s.name for s in policy.active_scopes(ctx.settings.scope, today)}
        typer.echo(f"enforcement: {ctx.settings.scope.enforcement}")
        for s in ctx.settings.scope.scopes:
            state = "active" if s.name in active else "expired"
            typer.echo(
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
    typer.echo(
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
