"""Optional API adapters: Shodan, Censys, VirusTotal, TinEye (M5).

No API keys were available while writing these, so the mocked responses are
synthetic, shaped after each vendor's official client (shodan-python,
censys-sdk-python, vt-py, pytineye). Live behaviour is untested until a key is
configured (see tests/integration).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from lynxgaze.adapters.api import ApiAdapter
from lynxgaze.adapters.base import RunContext
from lynxgaze.adapters.censys import CensysAdapter
from lynxgaze.adapters.shodan import ShodanAdapter
from lynxgaze.adapters.tineye import TinEyeAdapter
from lynxgaze.adapters.virustotal import VirusTotalAdapter, url_id
from lynxgaze.classify import normalize
from lynxgaze.config import AdapterSettings, RateLimitSettings, SandboxSettings, ScopeDefinition
from lynxgaze.context import AppContext
from lynxgaze.domain import (
    HealthState,
    LegalBasis,
    RelationshipType,
    RunStatus,
    ScanStatus,
    SeedType,
)
from lynxgaze.engine.budget import RequestBudget
from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
from lynxgaze.engine.ratelimit import HostRateLimiter
from lynxgaze.guardrails import consent
from lynxgaze.sandbox import Sandbox
from lynxgaze.storage.artifacts import ArtifactStore

KEY = "sk-test-0123456789abcdef"


def _adapter(cls: type[ApiAdapter], **options: Any) -> ApiAdapter:
    return cls(AdapterSettings(options=options), Sandbox(SandboxSettings()))


def _ctx(tmp_path: Path, app: AppContext | None = None) -> RunContext:
    return RunContext(
        sandbox=Sandbox(SandboxSettings()),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        workdir=tmp_path,
        timeout=30,
        rate_limiter=HostRateLimiter(RateLimitSettings(per_second=100, burst=10, hosts={})),
        budget=RequestBudget(app.db) if app else None,
    )


def _stored(ctx: RunContext) -> bytes:
    return b"".join(ctx.artifacts.get(a.sha256) for a in ctx.stored)


def _mock(handler: Any) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


# -- configuration --------------------------------------------------------------------


async def test_without_keys_tools_are_not_configured_and_do_not_degrade_scans(
    app_ctx: AppContext,
) -> None:
    consent.accept(app_ctx.db, app_ctx.operator)
    app_ctx.settings.scope.scopes.append(
        ScopeDefinition(name="t", authorization_ref="t", cidrs=["192.0.2.0/24"])  # type: ignore[list-item]
    )
    adapters = {a.name: _adapter(a) for a in (ShodanAdapter, CensysAdapter, VirusTotalAdapter)}
    for adapter in adapters.values():
        assert (await adapter.health()).state is HealthState.NOT_CONFIGURED
    orch = Orchestrator(app_ctx, dict(adapters))
    req = ScanRequest(
        normalize("192.0.2.10", SeedType.IP), "api adapter test", LegalBasis.OWN_ASSETS
    )
    outcome = await orch.scan(req)
    assert outcome.status is ScanStatus.COMPLETED
    assert outcome.tools == []
    assert sorted(outcome.not_configured) == ["censys", "shodan", "virustotal"]
    # Asking for an unconfigured tool explicitly reports it as skipped.
    explicit = await orch.scan(
        ScanRequest(
            normalize("192.0.2.10", SeedType.IP),
            "api adapter test",
            LegalBasis.OWN_ASSETS,
            tools=("shodan",),
        )
    )
    assert explicit.tools[0].status is RunStatus.SKIPPED
    assert "LYNX_SECRET_SHODAN_API_KEY" in (explicit.tools[0].error or "")


def test_tineye_is_off_by_default_even_with_a_key(monkeypatch: pytest.MonkeyPatch) -> None:
    from lynxgaze.config import load_settings

    monkeypatch.setenv("LYNX_SECRET_TINEYE_API_KEY", KEY)
    assert load_settings().adapter("tineye").enabled is False
    assert load_settings().adapter("shodan").options["domain_lookup"] is False


# -- Shodan ---------------------------------------------------------------------------

SHODAN_HOST = {  # shape: Shodan /shodan/host/{ip}?minify=true
    "ip_str": "192.0.2.10",
    "ports": [22, 443],
    "hostnames": ["vpn.example.com"],
    "org": "Example Org",
    "asn": "AS64500",
    "country_code": "US",
    "vulns": ["CVE-2024-0001"],
    "data": [{"banner": "SSH-2.0-OpenSSH_9.6 secret banner"}],
}


async def test_shodan_host_lookup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LYNX_SECRET_SHODAN_API_KEY", KEY)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=SHODAN_HOST)

    adapter = _adapter(ShodanAdapter)
    adapter.transport = _mock(handler)
    ctx = _ctx(tmp_path)
    result = await adapter.run(normalize("192.0.2.10", SeedType.IP), ctx)
    assert result.status is RunStatus.OK
    (req,) = seen
    assert req.url.path == "/shodan/host/192.0.2.10"
    assert req.url.params["minify"] == "true" and req.url.params["key"] == KEY
    (finding,) = result.findings
    assert finding.attributes["ports"] == [22, 443]
    assert finding.attributes["vulns"] == ["CVE-2024-0001"]
    rels = {(r["type"], r["key"]) for r in finding.attributes["relations"]}
    assert rels == {("associated_with", "vpn.example.com"), ("hosted_in_asn", "AS64500")}
    stored = _stored(ctx)
    assert KEY.encode() not in stored and b"secret banner" not in stored


@pytest.mark.parametrize(
    ("status", "expected", "retryable"),
    [(401, RunStatus.FAILED, False), (429, RunStatus.FAILED, True), (404, RunStatus.OK, False)],
)
async def test_shodan_error_handling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    status: int,
    expected: RunStatus,
    retryable: bool,
) -> None:
    monkeypatch.setenv("LYNX_SECRET_SHODAN_API_KEY", KEY)
    adapter = _adapter(ShodanAdapter)
    adapter.transport = _mock(
        lambda r: httpx.Response(status, headers={"Retry-After": "5"}, json={})
    )
    ctx = _ctx(tmp_path)
    result = await adapter.run(normalize("192.0.2.10", SeedType.IP), ctx)
    assert result.status is expected and result.retryable is retryable
    assert KEY not in (result.error or "")
    if status == 429:
        assert ctx.rate_limiter is not None
        assert ctx.rate_limiter.bucket("api.shodan.io")._paused_until > 0


async def test_shodan_key_never_appears_in_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LYNX_SECRET_SHODAN_API_KEY", KEY)

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}", request=request)

    adapter = _adapter(ShodanAdapter)
    adapter.transport = _mock(boom)
    result = await adapter.run(normalize("192.0.2.10", SeedType.IP), _ctx(tmp_path))
    assert result.status is RunStatus.FAILED and result.retryable
    assert KEY not in (result.error or "") and "[REDACTED]" in (result.error or "")


def test_shodan_domain_lookup_needs_opt_in() -> None:
    assert not _adapter(ShodanAdapter).can_handle(SeedType.DOMAIN)
    assert _adapter(ShodanAdapter, domain_lookup=True).can_handle(SeedType.DOMAIN)


# -- Censys ---------------------------------------------------------------------------

CENSYS_HOST = {  # shape: censys-sdk-python ResponseEnvelopeHostAsset
    "result": {
        "resource": {
            "ip": "192.0.2.10",
            "autonomous_system": {"asn": 64500, "name": "EXAMPLE-AS", "bgp_prefix": "192.0.2.0/24"},
            "location": {
                "country_code": "US",
                "city": "Springfield",
                "coordinates": {"latitude": 1},
            },
            "dns": {"names": ["www.example.com."]},
            "whois": {"organization": {"name": "Someone"}},
            "services": [
                {
                    "port": 443,
                    "protocol": "HTTP",
                    "transport_protocol": "tcp",
                    "banner": "HTTP/1.1 200 OK",
                    "cert": {"fingerprint_sha256": "ab"},
                    "software": [
                        {"vendor": "nginx", "product": "nginx", "version": "1.25", "evidence": []}
                    ],
                    "vulns": [{"id": "CVE-2024-0002", "severity": "high"}],
                }
            ],
        }
    }
}


async def test_censys_host_lookup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LYNX_SECRET_CENSYS_API_TOKEN", KEY)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=CENSYS_HOST)

    adapter = _adapter(CensysAdapter, organization_id="org-123")
    adapter.transport = _mock(handler)
    ctx = _ctx(tmp_path)
    result = await adapter.run(normalize("192.0.2.10", SeedType.IP), ctx)
    (req,) = seen
    assert req.url.path == "/v3/global/asset/host/192.0.2.10"
    assert req.headers["authorization"] == f"Bearer {KEY}"
    assert req.url.params["organization_id"] == "org-123"
    (finding,) = result.findings
    (svc,) = finding.attributes["services"]
    assert svc == {
        "port": 443,
        "protocol": "HTTP",
        "transport": "tcp",
        "software": [{"vendor": "nginx", "product": "nginx", "version": "1.25"}],
        "vulns": ["CVE-2024-0002:high"],
    }
    rels = {(r["type"], r["key"]) for r in finding.attributes["relations"]}
    assert ("in_netblock", "192.0.2.0/24") in rels and ("hosted_in_asn", "AS64500") in rels
    stored = _stored(ctx)
    for leaked in (b"HTTP/1.1 200", b"Someone", b"latitude", b"fingerprint", KEY.encode()):
        assert leaked not in stored


# -- VirusTotal -----------------------------------------------------------------------

VT_DOMAIN = {  # shape: VT API v3 domain object
    "data": {
        "id": "example.com",
        "type": "domain",
        "attributes": {
            "last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 60},
            "reputation": -5,
            "categories": {"VendorA": "phishing"},
            "registrar": "Example Registrar",
            "last_dns_records": [
                {"type": "A", "value": "192.0.2.10"},
                {"type": "NS", "value": "ns1.example.net"},
            ],
            "whois": "Registrant Name: Jane Doe",
            "last_analysis_results": {"VendorA": {"category": "malicious"}},
        },
    }
}


def test_url_id_matches_vt_py() -> None:
    assert url_id("http://www.virustotal.com/") == "aHR0cDovL3d3dy52aXJ1c3RvdGFsLmNvbS8"


async def test_virustotal_lookup_never_submits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LYNX_SECRET_VIRUSTOTAL_API_KEY", KEY)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.method == "GET"
        if request.url.path.startswith("/api/v3/urls/"):
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        return httpx.Response(200, json=VT_DOMAIN)

    adapter = _adapter(VirusTotalAdapter)
    adapter.transport = _mock(handler)
    ctx = _ctx(tmp_path)
    result = await adapter.run(normalize("example.com", SeedType.DOMAIN), ctx)
    (finding,) = result.findings
    assert seen[0].headers["x-apikey"] == KEY
    assert finding.attributes["flagged"] is True
    assert finding.attributes["categories"] == {"VendorA": "phishing"}
    assert {(r["type"], r["key"]) for r in finding.attributes["relations"]} == {
        ("resolves_to", "192.0.2.10"),
        ("uses_nameserver", "ns1.example.net"),
    }
    assert b"Jane Doe" not in _stored(ctx) and b"last_analysis_results" not in _stored(ctx)
    url = await adapter.run(normalize("https://example.com/login", SeedType.URL), _ctx(tmp_path))
    assert url.status is RunStatus.OK and url.findings == []  # never analysed: not submitted
    assert seen[1].url.path == "/api/v3/urls/" + url_id("https://example.com/login")


# -- TinEye ---------------------------------------------------------------------------

TINEYE = {  # shape: pytineye TinEyeResponse
    "code": 200,
    "results": {
        "matches": [
            {
                "domain": "news.example.com",
                "score": 88.5,
                "image_url": "https://news.example.com/img.jpg",
                "backlinks": [
                    {"backlink": "https://news.example.com/story", "crawl_date": "2026-01-02"}
                ],
            },
            {
                "domain": "xvideos.com",
                "score": 70,
                "backlinks": [{"backlink": "https://xvideos.com/x"}],
            },
        ]
    },
}


async def test_tineye_upload_and_sensitive_filtering(
    app_ctx: AppContext, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LYNX_SECRET_TINEYE_API_KEY", KEY)
    image = tmp_path / "photo.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=TINEYE)

    adapter = TinEyeAdapter(AdapterSettings(enabled=True), Sandbox(SandboxSettings()))
    adapter.transport = _mock(handler)
    consent.accept(app_ctx.db, app_ctx.operator)
    outcome = await Orchestrator(app_ctx, {"tineye": adapter}).scan(
        ScanRequest(
            normalize(str(image), SeedType.IMAGE), "image provenance check", LegalBasis.OWN_ASSETS
        )
    )
    (tool,) = outcome.tools
    assert tool.status is RunStatus.OK and tool.findings == 1
    (req,) = seen
    assert req.method == "POST" and req.headers["x-api-key"] == KEY
    assert b'name="image_upload"' in req.content
    from sqlalchemy import select

    from lynxgaze.storage.models import Entity, RelationshipRow

    with app_ctx.db.session() as s:
        keys = set(s.scalars(select(Entity.key)))
        rels = set(s.scalars(select(RelationshipRow.type)))
    assert "https://news.example.com/story" in keys
    assert not any("xvideos" in k for k in keys)
    assert RelationshipType.APPEARS_AT.value in rels


# -- budget ---------------------------------------------------------------------------


async def test_exhausted_budget_skips_the_tool(
    app_ctx: AppContext, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LYNX_SECRET_VIRUSTOTAL_API_KEY", KEY)
    adapter = _adapter(VirusTotalAdapter, daily_request_limit=1)
    adapter.transport = _mock(lambda r: httpx.Response(200, json=VT_DOMAIN))
    ctx = _ctx(tmp_path, app_ctx)
    first = await adapter.run(normalize("example.com", SeedType.DOMAIN), ctx)
    second = await adapter.run(normalize("example.com", SeedType.DOMAIN), ctx)
    assert first.status is RunStatus.OK
    assert second.status is RunStatus.SKIPPED and "daily request budget" in (second.error or "")


def test_virustotal_default_rate_limit_is_four_per_minute() -> None:
    from lynxgaze.config import load_settings

    assert load_settings().rate_limit.hosts["www.virustotal.com"] == pytest.approx(4 / 60)
