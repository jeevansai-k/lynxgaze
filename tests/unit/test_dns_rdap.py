"""DNS and RDAP adapters (M4)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from lynxgaze.adapters.base import RunContext
from lynxgaze.adapters.dnsrecords import DnsRecordsAdapter, records_to_relations
from lynxgaze.adapters.rdap import RdapAdapter, find_service, minimize
from lynxgaze.classify import normalize
from lynxgaze.config import AdapterSettings, RateLimitSettings, SandboxSettings
from lynxgaze.domain import (
    EntityType,
    RunStatus,
    SeedType,
)
from lynxgaze.engine.ratelimit import HostRateLimiter
from lynxgaze.sandbox import Sandbox
from lynxgaze.storage.artifacts import ArtifactStore

from ..fakes import FIXTURES

RDAP = FIXTURES / "rdap"


def _ctx(tmp_path: Path, **kw: Any) -> RunContext:
    return RunContext(
        sandbox=Sandbox(SandboxSettings()),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        workdir=tmp_path,
        timeout=30,
        **kw,
    )


# -- DNS ------------------------------------------------------------------------------


def test_dns_records_become_relations() -> None:
    relations = records_to_relations(
        {
            "A": ["93.184.215.14"],
            "NS": ["a.iana-servers.net."],
            "MX": ["0 ."],
            "PTR": ["host.example."],
        }
    )
    assert [(r["type"], r["key"]) for r in relations] == [
        ("resolves_to", "93.184.215.14"),
        ("uses_nameserver", "a.iana-servers.net"),
        ("reverse_dns", "host.example"),
    ]  # null MX ("0 .") means "no mail" and creates no relation


async def test_dns_adapter_queries_only_the_seed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[tuple[str, str]] = []
    answers = {"A": ["93.184.215.14"], "NS": ["a.iana-servers.net."], "TXT": ['"v=spf1 -all"']}

    async def fake_lookup(
        self: DnsRecordsAdapter, name: str, rtype: str
    ) -> tuple[list[str], str | None]:
        asked.append((name, rtype))
        return answers.get(rtype, []) if not name.startswith("_dmarc") else [
            '"v=DMARC1; p=reject"'
        ], None

    monkeypatch.setattr(DnsRecordsAdapter, "lookup", fake_lookup)
    adapter = DnsRecordsAdapter(AdapterSettings(), Sandbox(SandboxSettings()))
    result = await adapter.run(normalize("example.com", SeedType.DOMAIN), _ctx(tmp_path))
    assert result.status is RunStatus.OK
    assert {n for n, _ in asked} == {"example.com", "_dmarc.example.com"}
    (finding,) = result.findings
    assert finding.attributes["records"]["DMARC"] == ['"v=DMARC1; p=reject"']


async def test_dns_adapter_fails_when_every_query_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(
        self: DnsRecordsAdapter, name: str, rtype: str
    ) -> tuple[list[str], str | None]:
        return [], f"{rtype}: Timeout"

    monkeypatch.setattr(DnsRecordsAdapter, "lookup", broken)
    adapter = DnsRecordsAdapter(AdapterSettings(), Sandbox(SandboxSettings()))
    result = await adapter.run(normalize("8.8.8.8", SeedType.IP), _ctx(tmp_path))
    assert result.status is RunStatus.FAILED and result.retryable


# -- RDAP -----------------------------------------------------------------------------


def test_rdap_minimize_drops_contact_cards() -> None:
    doc = json.loads((RDAP / "ip-8-8-8-8.json").read_text())
    reduced, dropped = minimize(doc, "ip")
    assert dropped >= 1
    assert [e["fn"] for e in reduced["entities"]] == ["Google LLC"]
    assert "@" not in json.dumps(reduced)  # no contact emails survive


def test_rdap_bootstrap_lookup() -> None:
    dns_boot = json.loads((RDAP / "bootstrap-dns-excerpt.json").read_text())
    ip_boot = json.loads((RDAP / "bootstrap-ipv4-excerpt.json").read_text())
    assert find_service(dns_boot, "dns", "www.example.com") == "https://rdap.verisign.com/com/v1/"
    assert find_service(dns_boot, "dns", "example.org") is None
    assert find_service(ip_boot, "ipv4", "8.8.8.8") == "https://rdap.arin.net/registry/"


def rdap_transport(hits: list[str], status: int = 200) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        hits.append(url)
        if url.endswith("/rdap/dns.json"):
            return httpx.Response(200, content=(RDAP / "bootstrap-dns-excerpt.json").read_bytes())
        if url.endswith("/rdap/ipv4.json"):
            return httpx.Response(200, content=(RDAP / "bootstrap-ipv4-excerpt.json").read_bytes())
        if status != 200:
            return httpx.Response(status, headers={"Retry-After": "7"})
        if "/domain/" in url:
            return httpx.Response(200, content=(RDAP / "domain-example-com.json").read_bytes())
        return httpx.Response(200, content=(RDAP / "ip-8-8-8-8.json").read_bytes())

    return httpx.MockTransport(handler)


@pytest.fixture
def rdap_adapter(monkeypatch: pytest.MonkeyPatch) -> Iterator[RdapAdapter]:
    monkeypatch.setattr(RdapAdapter, "_bootstrap_cache", {})
    yield RdapAdapter(AdapterSettings(), Sandbox(SandboxSettings()))


async def test_rdap_domain_and_ip(rdap_adapter: RdapAdapter, tmp_path: Path) -> None:
    hits: list[str] = []
    rdap_adapter.transport = rdap_transport(hits)
    dom = await rdap_adapter.run(normalize("example.com", SeedType.DOMAIN), _ctx(tmp_path))
    (finding,) = dom.findings
    attrs = finding.attributes
    assert attrs["registrar"].endswith("Internet Assigned Numbers Authority")
    assert attrs["dnssec"] is True and attrs["created"].startswith("1995-08-14")
    assert "uses_nameserver" in {r["type"] for r in attrs["relations"]}

    ip = await rdap_adapter.run(normalize("8.8.8.8", SeedType.IP), _ctx(tmp_path))
    assert {f.entity_type for f in ip.findings} == {EntityType.IP, EntityType.NETBLOCK}
    ip_finding = next(f for f in ip.findings if f.entity_type is EntityType.IP)
    assert ip_finding.attributes["cidrs"] == ["8.8.8.0/24"]
    assert ip_finding.attributes["organization"] == "Google LLC"
    assert sum("/rdap/dns.json" in h for h in hits) == 1


async def test_rdap_rate_limit_and_not_found(rdap_adapter: RdapAdapter, tmp_path: Path) -> None:
    hits: list[str] = []
    limiter = HostRateLimiter(RateLimitSettings(per_second=100, burst=10))
    rdap_adapter.transport = rdap_transport(hits, status=429)
    limited = await rdap_adapter.run(
        normalize("example.com", SeedType.DOMAIN), _ctx(tmp_path, rate_limiter=limiter)
    )
    assert limited.status is RunStatus.FAILED and limited.retryable
    assert limiter.bucket("rdap.verisign.com")._paused_until > 0
    rdap_adapter.transport = rdap_transport(hits, status=404)
    missing = await rdap_adapter.run(normalize("example.com", SeedType.DOMAIN), _ctx(tmp_path))
    assert missing.status is RunStatus.OK and missing.findings == []
