from __future__ import annotations

import asyncio
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import select

from lynxgaze.adapters.holehe import HoleheAdapter, parse_output, sanitize_output
from lynxgaze.classify import normalize
from lynxgaze.config import AdapterSettings, SandboxSettings, Settings
from lynxgaze.context import AppContext
from lynxgaze.domain import (
    EntityType,
    LegalBasis,
    Polarity,
    RelationshipType,
    RunStatus,
    ScanStatus,
    SeedType,
)
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.guardrails import consent
from lynxgaze.guardrails.sensitive import SensitivePolicy
from lynxgaze.sandbox import Sandbox
from lynxgaze.storage import retention
from lynxgaze.storage.models import Entity, RelationshipRow

from ..fakes import HOLEHE_STDOUT, fake_holehe

EMAIL = "test@example.com"


def test_parses_recorded_output_and_withholds_sensitive_sites() -> None:
    clean, withheld, stripped = sanitize_output(HOLEHE_STDOUT.read_text(), SensitivePolicy())
    assert withheld == 7  # pornhub, redtube, xnxx, xvideos, babeshows, 7cups, caringbridge
    assert stripped == 0
    for domain in ("xnxx.com", "xvideos.com", "pornhub.com", "7cups.com", "caringbridge.org"):
        assert domain not in clean
    findings, stats = parse_output(clean, EMAIL, "c" * 64)
    assert stats == {"results": 113, "used": 9, "not_used": 29, "rate_limited": 67, "error": 8}
    used = {f.attributes["site"] for f in findings if f.polarity is Polarity.POSITIVE}
    assert "spotify.com" in used and "twitter.com" in used
    spotify = next(f for f in findings if f.attributes["site"] == "spotify.com")
    assert spotify.entity_type is EntityType.ACCOUNT
    assert spotify.entity_key == "spotify.com/email:test@example.com"
    assert spotify.confidence == 0.35


def test_recovery_details_are_never_kept() -> None:
    text = "[+] example-site.com ex****@gm***.com / +33 6 ** ** ** 12 / FullName Jane Doe\n"
    clean, _, stripped = sanitize_output(text, SensitivePolicy())
    assert stripped == 1
    assert clean == "[+] example-site.com\n"
    findings, _ = parse_output(text, EMAIL)
    assert "Jane" not in str(findings[0].attributes)


def test_legend_and_banner_lines_are_not_results() -> None:
    _, stats = parse_output("[+] Email used, [-] Email not used\nTwitter : @palenath\n", EMAIL)
    assert stats["results"] == 0


def test_argv_is_safe() -> None:
    adapter = HoleheAdapter(AdapterSettings(), Sandbox(SandboxSettings()))
    argv = adapter.build_argv("/bin/holehe", EMAIL)
    assert "--no-password-recovery" in argv
    assert "-C" not in argv and "--csv" not in argv
    assert argv[-2:] == ["--", EMAIL]
    assert HoleheAdapter.parse_version("usage: holehe\n\nholehe v1.61\n") == "1.61"


@pytest.fixture
def holehe_ctx(offline_settings: Settings, tools_bin: Path) -> Iterator[AppContext]:
    offline_settings.adapters["holehe"].binary = str(tools_bin / "holehe")
    offline_settings.adapters["holehe"].retries = 0
    ctx = AppContext.create(offline_settings)
    consent.accept(ctx.db, ctx.operator)
    yield ctx
    ctx.close()


def _scan(ctx: AppContext) -> object:
    return asyncio.run(
        Orchestrator(ctx).scan(
            ScanRequest(
                normalize(EMAIL, SeedType.EMAIL), "holehe adapter test run", LegalBasis.OTHER
            )
        )
    )


def test_email_scan_end_to_end(holehe_ctx: AppContext, tools_bin: Path) -> None:
    fake_holehe(tools_bin)
    outcome = _scan(holehe_ctx)
    assert outcome.status is ScanStatus.COMPLETED  # type: ignore[attr-defined]
    (tool,) = outcome.tools  # type: ignore[attr-defined]
    assert tool.adapter == "holehe" and tool.findings == 113
    with holehe_ctx.db.session() as s:
        edges = s.scalars(select(RelationshipRow.type)).all()
        keys = set(s.scalars(select(Entity.key)))
    assert set(edges) == {RelationshipType.REGISTERED_ON.value}
    assert not any("xvideos" in k or "xnxx" in k for k in keys)
    for path in holehe_ctx.artifacts.root.rglob("*"):
        if path.is_file():
            assert b"xvideos" not in path.read_bytes()

    result = retention.forget(
        holehe_ctx.db,
        holehe_ctx.artifacts,
        holehe_ctx.settings.reports_dir,
        normalize(EMAIL, SeedType.EMAIL),
        actor="t",
    )
    assert result.scans == 1
    with holehe_ctx.db.session() as s:
        assert not [k for k in s.scalars(select(Entity.key)) if "test@example.com" in k]


def test_self_update_is_blocked_and_reported(holehe_ctx: AppContext, tools_bin: Path) -> None:
    fake_holehe(tools_bin, "selfupdate")
    outcome = _scan(holehe_ctx)
    (tool,) = outcome.tools  # type: ignore[attr-defined]
    assert tool.status is RunStatus.FAILED
    assert "tried to update itself" in (tool.error or "")
    assert outcome.status is ScanStatus.COMPLETED_DEGRADED  # type: ignore[attr-defined]


def test_crash_without_results_fails(holehe_ctx: AppContext, tools_bin: Path) -> None:
    fake_holehe(tools_bin, "crash")
    (tool,) = _scan(holehe_ctx).tools  # type: ignore[attr-defined]
    assert tool.status is RunStatus.FAILED
    assert "no results" in (tool.error or "")


async def test_pip_shim_refuses_installs(tmp_path: Path) -> None:
    sandbox = Sandbox(SandboxSettings())
    shim = HoleheAdapter._install_pip_shim(tmp_path)
    proc = await sandbox.run(
        ["/bin/sh", "-c", "pip3 install --upgrade holehe"],
        workdir=tmp_path,
        timeout=10,
        extra_env={"PATH": f"{shim}:{sandbox.search_path}"},
    )
    assert proc.exit_code == 1
    assert b"disabled" in proc.stderr
