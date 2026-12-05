"""Amass and theHarvester adapters, and a full offline domain scan (M4)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from lynxgaze.adapters.amass import AmassAdapter, build_findings, read_asset_db
from lynxgaze.adapters.base import RunContext
from lynxgaze.adapters.dnsrecords import DnsRecordsAdapter
from lynxgaze.adapters.rdap import RdapAdapter
from lynxgaze.adapters.theharvester import (
    ALLOWED_SOURCES,
    TheHarvesterAdapter,
    _proxy_entry,
    hostname_confidence,
    parse_records,
)
from lynxgaze.classify import normalize
from lynxgaze.config import AdapterSettings, SandboxSettings, Settings
from lynxgaze.context import AppContext
from lynxgaze.domain import (
    EntityType,
    LegalBasis,
    RelationshipType,
    RunStatus,
    ScanStatus,
    SeedType,
)
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.guardrails import consent
from lynxgaze.sandbox import Sandbox
from lynxgaze.storage.artifacts import ArtifactStore
from lynxgaze.storage.models import RelationshipRow, Scan

from ..fakes import AMASS_DB, FIXTURES, HARVEST_JSONL, fake_amass, fake_theharvester
from .test_dns_rdap import rdap_transport

RDAP = FIXTURES / "rdap"


def _ctx(tmp_path: Path, **kw: Any) -> RunContext:
    return RunContext(
        sandbox=Sandbox(SandboxSettings()),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        workdir=tmp_path,
        timeout=30,
        **kw,
    )


# -- Amass -------------------------------------------------------------------------


def test_amass_database_is_read_into_hostnames_and_dns_relations() -> None:
    findings, stats = build_findings(read_asset_db(AMASS_DB), "owasp.org", "d" * 64)
    assert stats == {"names": 27, "outside_domain": 5, "resolved": 25, "dns_relations": 44}
    by_key = {f.entity_key: f for f in findings}
    assert by_key["owasp.org"].entity_type is EntityType.DOMAIN
    lists = by_key["lists.owasp.org"]
    assert lists.entity_type is EntityType.HOSTNAME and lists.attributes["resolved"] is True
    assert {
        "type": "resolves_to",
        "entity_type": "ip",
        "key": "174.138.70.208",
        "display": "174.138.70.208",
    } in lists.attributes["relations"]
    assert not any(k.endswith("in-addr.arpa") for k in by_key)


def test_amass_argv_is_passive_and_rigid() -> None:
    argv = AmassAdapter(AdapterSettings(), Sandbox(SandboxSettings())).build_argv(
        "/bin/amass", "owasp.org"
    )
    assert "-rigid" in argv
    assert not {"-active", "-brute", "-alts", "-dir"} & set(argv)
    assert argv[:4] == ["/bin/amass", "enum", "-d", "owasp.org"]


# -- theHarvester -------------------------------------------------------------------


def test_harvester_records_are_kept_only_inside_the_domain() -> None:
    records = [json.loads(line) for line in HARVEST_JSONL.read_text().splitlines()]
    records.append({"type": "hostname", "value": "evil.example.org", "sources": ["crtsh"]})
    findings, stats = parse_records(records, "example.com", "e" * 64)
    assert stats["hostnames"] == 40 and stats["outside_domain"] == 1
    assert stats["ips"] == 10 and stats["asns"] == 1 and stats["urls"] == 3
    assert stats["sources"] == 17 and stats["sources_failed"] == 6
    assert all(
        f.entity_key.endswith("example.com")
        for f in findings
        if f.entity_type in (EntityType.HOSTNAME, EntityType.DOMAIN)
    )
    assert hostname_confidence(1) == 0.4 and hostname_confidence(9) == 0.7


def test_only_passive_keyless_infrastructure_sources_are_allowed() -> None:
    forbidden = {
        "dehashed",
        "haveibeenpwned",
        "hibpverified",
        "hudsonrock",
        "intelx",
        "leaklookup",
        "darkeye",
        "hunter",
        "rocketreach",
        "tomba",
        "criminalip",
        "pentesttools",
        "shodanInternetDB",
        "subdomainfinderc99",
        "duckduckgo",
        "baidu",
        "yahoo",
    }
    assert not ALLOWED_SOURCES & forbidden


async def test_harvester_refuses_sources_outside_the_allowlist(tmp_path: Path) -> None:
    adapter = TheHarvesterAdapter(
        AdapterSettings(options={"sources": ["crtsh", "dehashed"]}), Sandbox(SandboxSettings())
    )
    result = await adapter.run(normalize("example.com", SeedType.DOMAIN), _ctx(tmp_path))
    assert result.status is RunStatus.FAILED
    assert "dehashed" in (result.error or "")
    with pytest.raises(ValueError):
        adapter.build_argv("/bin/theHarvester", "example.com", "/tmp/out", False)


def test_proxy_entry_for_harvester(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://user:pw@proxy.example:3128")
    assert _proxy_entry() == "user:pw@proxy.example:3128"
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8080")
    assert _proxy_entry() == "127.0.0.1:8080"
    monkeypatch.delenv("HTTPS_PROXY")
    assert _proxy_entry() is None


# -- full offline domain scan ---------------------------------------------------------


@pytest.fixture
def infra_ctx(
    offline_settings: Settings, tools_bin: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[AppContext]:
    offline_settings.scope.scopes = []
    from lynxgaze.config import ScopeDefinition

    offline_settings.scope.scopes.append(
        ScopeDefinition(name="t", authorization_ref="test", domains=["owasp.org"], cidrs=[])
    )
    for name in ("amass", "theHarvester"):
        offline_settings.adapters[name].binary = str(tools_bin / name)
        offline_settings.adapters[name].retries = 0
    monkeypatch.setattr(RdapAdapter, "transport", rdap_transport([], status=404))
    monkeypatch.setattr(RdapAdapter, "_bootstrap_cache", {})

    async def no_dns(
        self: DnsRecordsAdapter, name: str, rtype: str
    ) -> tuple[list[str], str | None]:
        return (["216.150.1.1"] if rtype == "A" and name == "owasp.org" else []), None

    monkeypatch.setattr(DnsRecordsAdapter, "lookup", no_dns)
    ctx = AppContext.create(offline_settings)
    consent.accept(ctx.db, ctx.operator)
    yield ctx
    ctx.close()


def test_domain_scan_end_to_end(infra_ctx: AppContext, tools_bin: Path) -> None:
    fake_amass(tools_bin)
    fake_theharvester(tools_bin)
    outcome = asyncio.run(
        Orchestrator(infra_ctx).scan(
            ScanRequest(
                normalize("owasp.org", SeedType.DOMAIN),
                "infra test scan",
                LegalBasis.AUTHORIZED_ENGAGEMENT,
            )
        )
    )
    assert outcome.status is ScanStatus.COMPLETED, outcome.tools
    by_tool = {t.adapter: t for t in outcome.tools}
    assert by_tool["amass"].findings == 27
    assert by_tool["theHarvester"].status is RunStatus.OK  # example.com data: all outside owasp.org
    with infra_ctx.db.session() as s:
        edges = [r.type for r in s.scalars(select(RelationshipRow))]
    assert edges.count(RelationshipType.HAS_SUBDOMAIN.value) == 26
    assert edges.count(RelationshipType.RESOLVES_TO.value) >= 44


def test_out_of_scope_domain_is_refused(infra_ctx: AppContext) -> None:
    outcome = asyncio.run(
        Orchestrator(infra_ctx).scan(
            ScanRequest(
                normalize("example.org", SeedType.DOMAIN), "infra test scan", LegalBasis.OWN_ASSETS
            )
        )
    )
    assert outcome.status is ScanStatus.REFUSED
    with infra_ctx.db.session() as s:
        assert s.get(Scan, outcome.scan_id).status == "refused"  # type: ignore[union-attr]
