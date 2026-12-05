"""VirusTotal adapter (API v3), optional, needs an API key.

Lookups only: ``GET https://www.virustotal.com/api/v3/{domains,ip_addresses,urls}/{id}``
with the ``x-apikey`` header (vt-py client). A URL's id is its unpadded
base64url encoding (vt-py ``url_id``). Lynx Gaze never submits URLs or files
for analysis: a submission is shared with VirusTotal's community, and URLs can
carry tokens or personal data. Never-analysed URLs simply return "not found".

Kept: analysis statistics, reputation, votes, categories, tags, and per type
registrar and DNS records (domains), ASN/owner/network/country (IPs), final URL
and title (URLs). Dropped: WHOIS text, certificates, per-engine results.
"""

from __future__ import annotations

import base64
import json
from typing import Any, ClassVar

from lynxgaze.adapters.api import ApiAdapter, ApiError
from lynxgaze.adapters.base import RunContext
from lynxgaze.adapters.infra import is_ip, normalize_host, relation
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    Polarity,
    RelationshipType,
    RunStatus,
    Seed,
    SeedType,
)
from lynxgaze.engine.budget import BudgetExceededError

API = "https://www.virustotal.com/api/v3"
REPUTATION_CONFIDENCE = 0.9
_COMMON = (
    "last_analysis_stats",
    "reputation",
    "total_votes",
    "tags",
    "categories",
    "last_analysis_date",
)
_BY_TYPE = {
    SeedType.DOMAIN: ("registrar", "creation_date", "last_dns_records"),
    SeedType.IP: ("asn", "as_owner", "network", "country"),
    SeedType.URL: ("last_final_url", "title", "threat_names", "last_http_response_code"),
}
_PATH = {SeedType.DOMAIN: "domains", SeedType.IP: "ip_addresses", SeedType.URL: "urls"}
_ENTITY = {
    SeedType.DOMAIN: EntityType.DOMAIN,
    SeedType.IP: EntityType.IP,
    SeedType.URL: EntityType.URL,
}


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def summarize(attributes: dict[str, Any], seed_type: SeedType) -> dict[str, Any]:
    keys = _COMMON + _BY_TYPE[seed_type]
    return {
        k: attributes[k]
        for k in keys
        if k in attributes and attributes[k] not in (None, [], {}, "")
    }


def _relations(summary: dict[str, Any]) -> list[dict[str, Any]]:
    relations = []
    for record in summary.get("last_dns_records") or []:
        rtype, value = record.get("type"), str(record.get("value") or "")
        if rtype in ("A", "AAAA") and is_ip(value):
            relations.append(relation(RelationshipType.RESOLVES_TO, EntityType.IP, value))
        elif rtype == "NS" and value:
            relations.append(
                relation(
                    RelationshipType.USES_NAMESERVER, EntityType.HOSTNAME, normalize_host(value)
                )
            )
        elif rtype == "MX" and value and value != ".":
            relations.append(
                relation(
                    RelationshipType.MAIL_HANDLED_BY, EntityType.HOSTNAME, normalize_host(value)
                )
            )
    if summary.get("asn"):
        relations.append(
            relation(RelationshipType.HOSTED_IN_ASN, EntityType.ASN, f"AS{summary['asn']}")
        )
    if summary.get("network"):
        relations.append(
            relation(RelationshipType.IN_NETBLOCK, EntityType.NETBLOCK, summary["network"])
        )
    return relations


class VirusTotalAdapter(ApiAdapter):
    name: ClassVar[str] = "virustotal"
    description: ClassVar[str] = "Reputation of domains, IPs and URLs from VirusTotal (API key)"
    seed_types = frozenset({SeedType.DOMAIN, SeedType.IP, SeedType.URL})
    methodology: ClassVar[str] = "reputation"
    required_secrets: ClassVar[tuple[str, ...]] = ("VIRUSTOTAL_API_KEY",)
    api_version: ClassVar[str] = "v3"

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        key = self.secret()
        if not key:
            return AdapterResult(
                status=RunStatus.SKIPPED, error="LYNX_SECRET_VIRUSTOTAL_API_KEY not set"
            )
        ident = url_id(seed.value) if seed.type is SeedType.URL else seed.value
        url = f"{API}/{_PATH[seed.type]}/{ident}"
        try:
            async with self.client({"x-apikey": key, "Accept": "application/json"}) as client:
                response = await self.request(ctx, client, "GET", url)
            if response.status_code == 404:
                return AdapterResult(status=RunStatus.OK, stats={"not_found": 1})
            self.check_status(response, what="VirusTotal")
            attributes = ((response.json().get("data") or {}).get("attributes")) or {}
        except (ApiError, BudgetExceededError, ValueError) as exc:
            return self.error_result(exc, ctx)
        summary = summarize(attributes, seed.type)
        artifact = ctx.store(
            json.dumps(summary, indent=2, sort_keys=True).encode(),
            "virustotal.json",
            "application/json",
        )
        stats = summary.get("last_analysis_stats") or {}
        attrs = dict(summary)
        attrs["flagged"] = bool(stats.get("malicious") or stats.get("suspicious"))
        attrs["relations"] = _relations(summary)
        finding = Finding(
            adapter=self.name,
            kind=FindingKind.REPUTATION,
            polarity=Polarity.POSITIVE,
            entity_type=_ENTITY[seed.type],
            entity_key=seed.value,
            entity_display=seed.value,
            confidence=REPUTATION_CONFIDENCE,
            attributes=attrs,
            artifact_sha256=artifact.sha256,
            artifact_locator="json:$",
        )
        return AdapterResult(
            status=RunStatus.OK,
            findings=[finding],
            artifacts=list(ctx.stored),
            stats={"malicious": int(stats.get("malicious") or 0)},
        )
