"""Shodan adapter (https://developer.shodan.io), optional, needs an API key.

IP seeds: ``GET https://api.shodan.io/shodan/host/{ip}?key=...&minify=true``.
``minify`` returns the open ports and general host information without the raw
service banners (shodan-python client, ``Shodan.host``); Lynx Gaze keeps only
that summary. Domain seeds (``/dns/domain/{domain}``) cost query credits and need
a paid plan, so they run only with ``options.domain_lookup: true``.

The key is sent as a URL parameter, as the official client does; it is never
stored, and error messages are redacted.
"""

from __future__ import annotations

import json
from typing import Any, ClassVar

from lynxgaze.adapters.api import ApiAdapter, ApiError
from lynxgaze.adapters.base import RunContext
from lynxgaze.adapters.infra import in_domain, is_ip, normalize_host, relation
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

API = "https://api.shodan.io"
EXPOSURE_CONFIDENCE = 0.85
_HOST_FIELDS = (
    "ip_str",
    "ports",
    "hostnames",
    "domains",
    "org",
    "isp",
    "asn",
    "os",
    "country_code",
    "city",
    "last_update",
    "tags",
    "vulns",
)


def summarize_host(doc: dict[str, Any]) -> dict[str, Any]:
    """Keep the host summary; drop banners and anything else."""
    out = {k: doc[k] for k in _HOST_FIELDS if k in doc and doc[k] not in (None, [], "")}
    vulns = out.get("vulns")
    if isinstance(vulns, dict):  # some responses map CVE -> details
        out["vulns"] = sorted(vulns)
    return out


def host_findings(summary: dict[str, Any], ip: str, sha: str | None) -> list[Finding]:
    relations = [
        relation(RelationshipType.ASSOCIATED_WITH, EntityType.HOSTNAME, normalize_host(h))
        for h in summary.get("hostnames", [])
    ]
    asn = str(summary.get("asn") or "").upper()
    if asn.startswith("AS"):
        relations.append(relation(RelationshipType.HOSTED_IN_ASN, EntityType.ASN, asn))
    attrs = {k: v for k, v in summary.items() if k != "ip_str"}
    attrs["relations"] = relations
    return [
        Finding(
            adapter=ShodanAdapter.name,
            kind=FindingKind.INTERNET_EXPOSURE,
            polarity=Polarity.POSITIVE,
            entity_type=EntityType.IP,
            entity_key=ip,
            entity_display=ip,
            confidence=EXPOSURE_CONFIDENCE,
            attributes=attrs,
            artifact_sha256=sha,
            artifact_locator="json:$",
        )
    ]


def domain_findings(doc: dict[str, Any], domain: str, sha: str | None) -> list[Finding]:
    records: dict[str, list[dict[str, Any]]] = {}
    for item in doc.get("data") or []:
        sub = str(item.get("subdomain") or "")
        host = normalize_host(f"{sub}.{domain}" if sub else domain)
        if in_domain(host, domain):
            records.setdefault(host, []).append(item)
    for sub in doc.get("subdomains") or []:
        records.setdefault(normalize_host(f"{sub}.{domain}"), [])
    findings = []
    for host, items in sorted(records.items()):
        relations = []
        for item in items:
            value = str(item.get("value") or "")
            if item.get("type") in ("A", "AAAA") and is_ip(value):
                relations.append(relation(RelationshipType.RESOLVES_TO, EntityType.IP, value))
            elif item.get("type") == "CNAME" and value:
                relations.append(
                    relation(RelationshipType.ALIAS_OF, EntityType.HOSTNAME, normalize_host(value))
                )
        findings.append(
            Finding(
                adapter=ShodanAdapter.name,
                kind=FindingKind.ASSET_DISCOVERED,
                polarity=Polarity.POSITIVE,
                entity_type=EntityType.DOMAIN if host == domain else EntityType.HOSTNAME,
                entity_key=host,
                entity_display=host,
                confidence=0.7 if relations else 0.5,
                attributes={"relations": relations},
                artifact_sha256=sha,
                artifact_locator=f"json:subdomain={host}",
            )
        )
    return findings


class ShodanAdapter(ApiAdapter):
    name: ClassVar[str] = "shodan"
    description: ClassVar[str] = "Open ports, services and known CVEs from Shodan (API key)"
    seed_types = frozenset({SeedType.IP, SeedType.DOMAIN})
    methodology: ClassVar[str] = "internet-scan"
    required_secrets: ClassVar[tuple[str, ...]] = ("SHODAN_API_KEY",)
    api_version: ClassVar[str] = "rest"

    def can_handle(self, seed_type: SeedType) -> bool:
        if seed_type is SeedType.DOMAIN:
            return bool(self.options.get("domain_lookup", False))
        return super().can_handle(seed_type)

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        key = self.secret()
        if not key:
            return AdapterResult(
                status=RunStatus.SKIPPED, error="LYNX_SECRET_SHODAN_API_KEY not set"
            )
        if seed.type is SeedType.IP:
            url, params = f"{API}/shodan/host/{seed.value}", {"key": key, "minify": "true"}
        else:
            url, params = f"{API}/dns/domain/{seed.value}", {"key": key}
        try:
            async with self.client() as client:
                response = await self.request(ctx, client, "GET", url, params=params)
            if response.status_code == 404:
                return AdapterResult(status=RunStatus.OK, stats={"no_information": 1})
            self.check_status(response, what="Shodan")
            doc = response.json()
        except (ApiError, BudgetExceededError, ValueError) as exc:
            return self.error_result(exc, ctx)

        if seed.type is SeedType.IP:
            summary = summarize_host(doc)
            artifact = ctx.store(
                json.dumps(summary, indent=2, sort_keys=True).encode(),
                "shodan-host.json",
                "application/json",
            )
            findings = host_findings(summary, seed.value, artifact.sha256)
            stats = {"ports": len(summary.get("ports", [])), "vulns": len(summary.get("vulns", []))}
        else:
            kept = {
                "domain": doc.get("domain"),
                "subdomains": doc.get("subdomains"),
                "data": doc.get("data"),
            }
            artifact = ctx.store(
                json.dumps(kept, indent=2, sort_keys=True).encode(),
                "shodan-domain.json",
                "application/json",
            )
            findings = domain_findings(doc, seed.value, artifact.sha256)
            stats = {"hostnames": len(findings)}
        return AdapterResult(
            status=RunStatus.OK, findings=findings, artifacts=list(ctx.stored), stats=stats
        )
