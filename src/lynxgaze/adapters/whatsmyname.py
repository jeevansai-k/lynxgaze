"""WhatsMyName adapter: Lynx Gaze's own checker over the WhatsMyName dataset.

WhatsMyName (https://github.com/WebBreacher/WhatsMyName) is a list of site
detections, not a program, licensed CC BY-SA 4.0. The project was archived on
2026-11-09 and the dataset is frozen (691 sites), so its detections will slowly
go stale. This adapter is therefore **off by default** and its results get low
confidence. The dataset is downloaded at install time, pinned by commit and
sha256 (``tools/data.lock``), and never modified.

Detection, per the dataset's documentation: a site reports the account as
present when the HTTP status equals ``e_code`` and the body contains
``e_string``; absent when the status equals ``m_code`` and the body contains
``m_string``; anything else is inconclusive.

Conservative choices:

* GET requests only; entries that need a POST body are skipped.
* Redirects are not followed (the detections expect the first response).
* Response bodies are read up to 2 MiB.
* Every request goes through the shared per-host rate limiter, which also
  honours ``Retry-After`` on HTTP 429.
* Categories with special-category data (NSFW, dating, health, political) and
  withheld platforms are never checked.
* Only the status code and the verdict of each check are kept as evidence,
  not the response bodies.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import quote

import httpx

from lynxgaze.adapters.base import Adapter, RunContext
from lynxgaze.config import RateLimitSettings
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    HealthReport,
    HealthState,
    Polarity,
    RunStatus,
    Seed,
    SeedType,
)
from lynxgaze.engine.normalize import account_display, account_key, platform_of
from lynxgaze.engine.ratelimit import HostRateLimiter
from lynxgaze.guardrails.sensitive import SENSITIVE_WMN_CATEGORIES, SensitivePolicy

DEFAULT_DATA_FILE = Path("/opt/lynx-tools/data/wmn-data.json")
#: sha256 of wmn-data.json at commit abcb19d (2026-11-09), the final release.
PINNED_DATA_SHA256 = "a8b8385bee4b4c79f1fcdd458749ec89ba9d8dab94230353d09020b90b436324"
FOUND_CONFIDENCE = 0.4
MAX_BODY_BYTES = 2 * 1024 * 1024
DEFAULT_USER_AGENT = (
    # The detections were written against browser responses; many sites answer
    # differently to unknown clients. Configurable with options.user_agent.
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
)
_REQUIRED_KEYS = ("name", "uri_check", "e_code", "e_string", "m_code", "m_string", "cat")


def load_sites(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_bytes())
    sites = data.get("sites") if isinstance(data, dict) else None
    if not isinstance(sites, list):
        raise ValueError("dataset has no 'sites' list")
    for site in sites:
        missing = [k for k in _REQUIRED_KEYS if k not in site]
        if missing:
            raise ValueError(f"site {site.get('name')!r} lacks {missing}")
    return sites


def select_sites(
    sites: list[dict[str, Any]], policy: SensitivePolicy
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Sites to check, and counts of the ones skipped and why."""
    chosen: list[dict[str, Any]] = []
    skipped = {"skipped_invalid": 0, "skipped_post": 0, "withheld_sensitive": 0}
    for site in sites:
        if site.get("valid") is False:
            skipped["skipped_invalid"] += 1
        elif site.get("post_body"):
            skipped["skipped_post"] += 1
        elif site["cat"] in SENSITIVE_WMN_CATEGORIES or policy.withholds(
            platform_of(site.get("uri_pretty") or site["uri_check"])
        ):
            skipped["withheld_sensitive"] += 1
        else:
            chosen.append(site)
    return chosen, skipped


def build_url(template: str, username: str, strip_chars: str = "") -> str:
    for ch in strip_chars:
        username = username.replace(ch, "")
    return template.replace("{account}", quote(username, safe=""))


def verdict(site: dict[str, Any], status: int, body: str) -> str:
    if status == int(site["e_code"]) and site["e_string"] in body:
        return "found"
    if status == int(site["m_code"]) and site["m_string"] in body:
        return "missing"
    return "unexpected_response"


class WhatsMyNameAdapter(Adapter):
    name: ClassVar[str] = "whatsmyname"
    description: ClassVar[str] = (
        "Username checks from the archived WhatsMyName dataset (off by default)"
    )
    seed_types = frozenset({SeedType.USERNAME})
    methodology: ClassVar[str] = "username-probe"
    pinned_version: ClassVar[str | None] = f"data-{PINNED_DATA_SHA256[:12]}"
    #: Tests inject a mock transport here.
    transport: httpx.AsyncBaseTransport | None = None

    def data_file(self) -> Path:
        return Path(self.options.get("data_file") or DEFAULT_DATA_FILE)

    async def health(self) -> HealthReport:
        path = self.data_file()
        if not path.is_file():
            return HealthReport(
                adapter=self.name,
                state=HealthState.UNAVAILABLE,
                detail=f"dataset not installed at {path} (run scripts/install-tools.sh)",
            )
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        version = f"data-{digest[:12]}"
        try:
            load_sites(path)
        except (ValueError, json.JSONDecodeError) as exc:
            return HealthReport(
                adapter=self.name,
                state=HealthState.DEGRADED,
                tool_version=version,
                detail=f"dataset unreadable: {exc}",
            )
        return HealthReport(adapter=self.name, state=HealthState.HEALTHY, tool_version=version)

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        path = self.data_file()
        try:
            sites = load_sites(path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return AdapterResult(status=RunStatus.SKIPPED, error=f"dataset unavailable: {exc}")
        chosen, stats = select_sites(sites, ctx.policy)
        only = {str(n).lower() for n in self.options.get("sites", [])}
        if only:
            chosen = [s for s in chosen if s["name"].lower() in only]
        limiter = ctx.rate_limiter or HostRateLimiter(RateLimitSettings())
        semaphore = asyncio.Semaphore(int(self.options.get("max_concurrency", 20)))
        timeout = float(self.options.get("site_timeout", 15))
        headers = {"User-Agent": str(self.options.get("user_agent") or DEFAULT_USER_AGENT)}

        async with httpx.AsyncClient(
            transport=self.transport,
            follow_redirects=False,
            timeout=timeout,
            headers=headers,
        ) as client:

            async def check(site: dict[str, Any]) -> dict[str, Any]:
                url = build_url(site["uri_check"], seed.value, site.get("strip_bad_char", ""))
                record: dict[str, Any] = {"site": site["name"], "url": url}
                async with semaphore:
                    await limiter.acquire(url)
                    try:
                        async with client.stream(
                            "GET", url, headers=site.get("headers") or {}
                        ) as response:
                            body = bytearray()
                            async for chunk in response.aiter_bytes():
                                body.extend(chunk[: MAX_BODY_BYTES - len(body)])
                                if len(body) >= MAX_BODY_BYTES:
                                    break
                    except httpx.HTTPError as exc:
                        record.update(status=None, verdict="error", error=type(exc).__name__)
                        return record
                record["status"] = response.status_code
                if response.status_code == 429:
                    retry_after = response.headers.get("retry-after", "")
                    limiter.pause(url, float(retry_after) if retry_after.isdigit() else 60.0)
                    record["verdict"] = "rate_limited"
                    return record
                record["verdict"] = verdict(
                    site, response.status_code, body.decode("utf-8", "replace")
                )
                return record

            records = await asyncio.gather(*(check(s) for s in chosen))

        evidence = "".join(json.dumps(r, sort_keys=True) + "\n" for r in records)
        artifact = ctx.store(evidence.encode("utf-8"), "checks.jsonl", "application/x-ndjson")
        findings = []
        by_name = {s["name"]: s for s in chosen}
        for line_number, record in enumerate(records, start=1):
            state = record["verdict"]
            stats[state] = stats.get(state, 0) + 1
            site = by_name[record["site"]]
            polarity = {
                "found": Polarity.POSITIVE,
                "missing": Polarity.NEGATIVE,
            }.get(state, Polarity.INCONCLUSIVE)
            profile = build_url(
                site.get("uri_pretty") or site["uri_check"],
                seed.value,
                site.get("strip_bad_char", ""),
            )
            platform = platform_of(profile)
            if not platform:
                continue
            findings.append(
                Finding(
                    adapter=self.name,
                    kind=FindingKind.ACCOUNT_PRESENCE,
                    polarity=polarity,
                    entity_type=EntityType.ACCOUNT,
                    entity_key=account_key(platform, seed.value),
                    entity_display=account_display(platform, seed.value),
                    confidence=FOUND_CONFIDENCE if polarity is Polarity.POSITIVE else 0.0,
                    attributes={
                        "site": site["name"],
                        "platform": platform,
                        "url": profile,
                        "tool_status": state,
                        "http_status": record.get("status"),
                        "category": site["cat"],
                    },
                    artifact_sha256=artifact.sha256,
                    artifact_locator=f"jsonl:line={line_number}",
                )
            )
        stats["checked"] = len(records)
        inconclusive = (
            stats.get("error", 0)
            + stats.get("rate_limited", 0)
            + stats.get("unexpected_response", 0)
        )
        status = RunStatus.OK
        error = None
        if records and inconclusive / len(records) >= 0.8:
            status = RunStatus.PARTIAL
            error = (
                f"{inconclusive} of {len(records)} checks were inconclusive; results are incomplete"
            )
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return AdapterResult(
            status=status,
            findings=findings,
            artifacts=list(ctx.stored),
            error=error,
            stats=stats,
            tool_version=f"data-{digest[:12]}",
        )
