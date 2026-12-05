from __future__ import annotations

import io
import json
from collections.abc import Iterator
from pathlib import Path

import jsonschema
import networkx as nx
import pytest

from lynxgaze.classify import normalize
from lynxgaze.config import Settings
from lynxgaze.context import AppContext
from lynxgaze.domain import EntityType, Finding, FindingKind, LegalBasis, Polarity, SeedType
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.guardrails import consent
from lynxgaze.reports.model import Report, build_report, json_schema
from lynxgaze.reports.render import ReportFormat, to_graphml, to_html, to_json, write_reports
from lynxgaze.storage import repo

from ..fakes import FakeAdapter, account_finding, fake_maigret, fake_sherlock

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def report(offline_settings: Settings, tools_bin: Path) -> Iterator[Report]:
    fake_sherlock(tools_bin)
    fake_maigret(tools_bin)
    ctx = AppContext.create(offline_settings)
    consent.accept(ctx.db, ctx.operator)
    try:
        import asyncio

        outcome = asyncio.run(
            Orchestrator(ctx).scan(
                ScanRequest(
                    normalize("mozilla", SeedType.USERNAME),
                    "report rendering test",
                    LegalBasis.OTHER,
                )
            )
        )
        with ctx.db.session() as s:
            scan = repo.get_scan(s, outcome.scan_id)
            assert scan is not None
            yield build_report(s, scan)
    finally:
        ctx.close()


def test_published_schema_is_current() -> None:
    published = json.loads((ROOT / "docs" / "report.schema.json").read_text())
    assert published == json.loads(json.dumps(json_schema())), (
        "run: lynx schema > docs/report.schema.json"
    )


def test_json_report_validates_against_schema(report: Report) -> None:
    jsonschema.validate(json.loads(to_json(report)), json_schema())
    assert report.summary.findings_total > 0
    assert report.disclaimer


def test_graphml_round_trips(report: Report) -> None:
    graph = nx.read_graphml(io.BytesIO(to_graphml(report).encode()))
    assert graph.number_of_nodes() == len(report.entities)
    assert graph.number_of_edges() == len(report.relationships)
    seed_nodes = [
        n
        for n, d in graph.nodes(data=True)
        if d.get("type") == "username" and d.get("key") == "mozilla"
    ]
    assert len(seed_nodes) == 1


def test_write_reports(report: Report, tmp_path: Path) -> None:
    paths = write_reports(report, tmp_path / "out", list(ReportFormat))
    assert sorted(p.suffix for p in paths) == [".graphml", ".html", ".json"]


async def test_html_escapes_hostile_tool_output(app_ctx: AppContext) -> None:
    consent.accept(app_ctx.db, app_ctx.operator)
    evil = Finding(
        adapter="evil",
        kind=FindingKind.ACCOUNT_PRESENCE,
        polarity=Polarity.POSITIVE,
        entity_type=EntityType.ACCOUNT,
        entity_key="x.com/mozilla",
        entity_display="<script>alert(1)</script>",
        confidence=0.5,
        attributes={
            "url": "javascript:alert(1)",
            "profile": {"bio": "<img src=x onerror=alert(1)>"},
        },
    )
    adapters = {
        "evil": FakeAdapter("evil", findings=[evil]),
        "ok": FakeAdapter("ok", findings=[account_finding("ok", "y.com", "mozilla")]),
    }
    outcome = await Orchestrator(app_ctx, adapters).scan(
        ScanRequest(normalize("mozilla", SeedType.USERNAME), "xss rendering test", LegalBasis.OTHER)
    )
    with app_ctx.db.session() as s:
        scan = repo.get_scan(s, outcome.scan_id)
        assert scan is not None
        html = to_html(build_report(s, scan))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert 'href="javascript:' not in html
    assert "<img src=x" not in html
    assert "Content-Security-Policy" in html
