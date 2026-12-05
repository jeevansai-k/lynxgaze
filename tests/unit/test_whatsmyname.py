from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from lynxgaze.adapters.base import RunContext
from lynxgaze.adapters.whatsmyname import (
    PINNED_DATA_SHA256,
    WhatsMyNameAdapter,
    build_url,
    load_sites,
    select_sites,
    verdict,
)
from lynxgaze.classify import normalize
from lynxgaze.config import AdapterSettings, RateLimitSettings, SandboxSettings, load_settings
from lynxgaze.domain import HealthState, Polarity, RunStatus, SeedType
from lynxgaze.engine.ratelimit import HostRateLimiter
from lynxgaze.guardrails.sensitive import SensitivePolicy
from lynxgaze.sandbox import Sandbox
from lynxgaze.storage.artifacts import ArtifactStore

from ..fakes import WMN_EXCERPT

ROOT = Path(__file__).resolve().parents[2]


def _adapter(data_file: Path = WMN_EXCERPT, **opts: object) -> WhatsMyNameAdapter:
    return WhatsMyNameAdapter(
        AdapterSettings(options={"data_file": str(data_file), **opts}), Sandbox(SandboxSettings())
    )


def test_selection_skips_post_invalid_and_sensitive_entries() -> None:
    chosen, skipped = select_sites(load_sites(WMN_EXCERPT), SensitivePolicy())
    names = {s["name"] for s in chosen}
    assert names == {"247sports", "Aparat", "Blogspot", "VK"}
    assert skipped == {"skipped_invalid": 1, "skipped_post": 1, "withheld_sensitive": 2}


def test_url_building_encodes_and_strips() -> None:
    assert build_url("https://x.example/u/{account}", "a b/c") == "https://x.example/u/a%20b%2Fc"
    assert (
        build_url("https://{account}.blogspot.com", "jo_hn.doe", "._")
        == "https://johndoe.blogspot.com"
    )


def test_verdict_needs_both_status_and_string() -> None:
    site = {"e_code": 200, "e_string": "profile", "m_code": 404, "m_string": "not found"}
    assert verdict(site, 200, "a profile page") == "found"
    assert verdict(site, 404, "page not found") == "missing"
    assert verdict(site, 200, "captcha") == "unexpected_response"
    assert verdict(site, 503, "profile") == "unexpected_response"


def _transport(seen: list[str]) -> httpx.MockTransport:
    sites = {s["name"]: s for s in load_sites(WMN_EXCERPT)}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen.append(url)
        assert request.method == "GET"
        if "247sports" in url:
            return httpx.Response(200, text=f"<div>{sites['247sports']['e_string']}</div>")
        if "aparat" in url:
            return httpx.Response(404, text=sites["Aparat"]["m_string"])
        if "blogspot" in url:
            return httpx.Response(429, headers={"Retry-After": "30"})
        raise httpx.ConnectError("boom", request=request)

    return httpx.MockTransport(handler)


async def test_run_classifies_responses(tmp_path: Path) -> None:
    seen: list[str] = []
    adapter = _adapter()
    adapter.transport = _transport(seen)
    limiter = HostRateLimiter(RateLimitSettings(per_second=100, burst=10))
    ctx = RunContext(
        sandbox=adapter.sandbox,
        artifacts=ArtifactStore(tmp_path / "a"),
        workdir=tmp_path,
        timeout=30,
        rate_limiter=limiter,
    )
    result = await adapter.run(normalize("mozilla", SeedType.USERNAME), ctx)
    assert result.status is RunStatus.OK
    by_site = {f.attributes["site"]: f for f in result.findings}
    assert by_site["247sports"].polarity is Polarity.POSITIVE
    assert by_site["247sports"].entity_key == "247sports.com/mozilla"
    assert by_site["Aparat"].polarity is Polarity.NEGATIVE
    assert by_site["Blogspot"].attributes["tool_status"] == "rate_limited"
    assert by_site["VK"].attributes["tool_status"] == "error"
    assert result.stats["checked"] == 4 and result.stats["withheld_sensitive"] == 2
    assert not any("admireme" in u.lower() or "garmin" in u.lower() for u in seen)
    # Retry-After paused the host.
    assert limiter.bucket("https://mozilla.blogspot.com")._paused_until > 0
    evidence = ctx.artifacts.get(result.artifacts[0].sha256).decode()
    assert len(evidence.splitlines()) == 4 and "verdict" in evidence


async def test_health_reports_missing_and_installed_data(tmp_path: Path) -> None:
    missing = await _adapter(tmp_path / "nope.json").health()
    assert missing.state is HealthState.UNAVAILABLE
    ok = await _adapter().health()
    assert ok.state is HealthState.HEALTHY and ok.tool_version.startswith("data-")


def test_disabled_by_default_and_pinned_to_the_lock() -> None:
    assert load_settings().adapter("whatsmyname").enabled is False
    lock = (ROOT / "tools" / "data.lock").read_text()
    assert f"wmn-data.json          {PINNED_DATA_SHA256}" in lock


@pytest.mark.parametrize("bad", [b"[]", b'{"sites": [{"name": "x"}]}'])
def test_malformed_dataset_is_rejected(tmp_path: Path, bad: bytes) -> None:
    path = tmp_path / "d.json"
    path.write_bytes(bad)
    with pytest.raises(ValueError):
        load_sites(path)
    assert json.loads(bad) is not None
