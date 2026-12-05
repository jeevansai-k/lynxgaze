"""Censys Platform adapter (https://docs.censys.com), optional, needs a token.

IP seeds: ``GET https://api.platform.censys.io/v3/global/asset/host/{ip}`` with
``Authorization: Bearer <personal access token>`` and, optionally, the
``organization_id`` query parameter (censys-sdk-python, ``global_data.get_host``).
The older Search v1/v2 APIs carry a deprecation notice and are not used.

Kept: autonomous system, country and city, DNS names, and per service the port,
protocol, transport, software (vendor/product/version/CPE) and vulnerability
IDs with severity. Banners, certificates, WHOIS and coordinates are dropped.
"""

from __future__ import annotations

import json
from typing import Any, ClassVar

from lynxgaze.adapters.api import ApiAdapter, ApiError
from lynxgaze.adapters.base import RunContext
from lynxgaze.adapters.infra import normalize_host, relation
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

API = "https://api.platform.censys.io"
EXPOSURE_CONFIDENCE = 0.85


def _software(service: dict[str, Any]) -> list[dict[str, Any]]:
    keep = ("vendor", "product", "version", "cpe")
    return [
        {k: s[k] for k in keep if s.get(k)}
        for s in service.get("software") or []
        if isinstance(s, dict)
    ]


def summarize_host(resource: dict[str, Any]) -> dict[str, Any]:
    asys = resource.get("autonomous_system") or {}
    location = resource.get("location") or {}
    services = []
    for svc in resource.get("services") or []:
        if not isinstance(svc, dict):
            continue
        services.append(
            {
                "port": svc.get("port"),
                "protocol": svc.get("protocol"),
                "transport": svc.get("transport_protocol"),
                "software": _software(svc),
                "vulns": sorted(
                    {
                        f"{v.get('id')}:{v.get('severity') or '?'}"
                        for v in svc.get("vulns") or []
                        if isinstance(v, dict) and v.get("id")
                    }
                ),
            }
        )
    return {
        "ip": resource.get("ip"),
        "asn": asys.get("asn"),
        "as_name": asys.get("name"),
        "bgp_prefix": asys.get("bgp_prefix"),
        "country": location.get("country_code") or location.get("country"),
        "city": location.get("city"),
        "dns_names": sorted(
            {normalize_host(n) for n in (resource.get("dns") or {}).get("names") or []}
        ),
        "services": sorted(services, key=lambda s: (s.get("port") or 0, s.get("protocol") or "")),
    }


def host_findings(summary: dict[str, Any], ip: str, sha: str | None) -> list[Finding]:
    relations = [
        relation(RelationshipType.ASSOCIATED_WITH, EntityType.HOSTNAME, n)
        for n in summary["dns_names"]
    ]
    if summary.get("asn"):
        relations.append(
            relation(RelationshipType.HOSTED_IN_ASN, EntityType.ASN, f"AS{summary['asn']}")
        )
    if summary.get("bgp_prefix"):
        relations.append(
            relation(RelationshipType.IN_NETBLOCK, EntityType.NETBLOCK, summary["bgp_prefix"])
        )
    attrs = {k: v for k, v in summary.items() if k != "ip"}
    attrs["ports"] = sorted({s["port"] for s in summary["services"] if s.get("port")})
    attrs["relations"] = relations
    return [
        Finding(
            adapter=CensysAdapter.name,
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


class CensysAdapter(ApiAdapter):
    name: ClassVar[str] = "censys"
    description: ClassVar[str] = "Services, software and CVEs from the Censys Platform (API token)"
    seed_types = frozenset({SeedType.IP})
    methodology: ClassVar[str] = "internet-scan"
    required_secrets: ClassVar[tuple[str, ...]] = ("CENSYS_API_TOKEN",)
    api_version: ClassVar[str] = "v3"

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        token = self.secret()
        if not token:
            return AdapterResult(
                status=RunStatus.SKIPPED, error="LYNX_SECRET_CENSYS_API_TOKEN not set"
            )
        params = {}
        if self.options.get("organization_id"):
            params["organization_id"] = str(self.options["organization_id"])
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        try:
            async with self.client(headers) as client:
                response = await self.request(
                    ctx, client, "GET", f"{API}/v3/global/asset/host/{seed.value}", params=params
                )
            if response.status_code == 404:
                return AdapterResult(status=RunStatus.OK, stats={"no_information": 1})
            self.check_status(response, what="Censys")
            resource = ((response.json().get("result") or {}).get("resource")) or {}
        except (ApiError, BudgetExceededError, ValueError) as exc:
            return self.error_result(exc, ctx)
        summary = summarize_host(resource)
        artifact = ctx.store(
            json.dumps(summary, indent=2, sort_keys=True).encode(),
            "censys-host.json",
            "application/json",
        )
        findings = host_findings(summary, seed.value, artifact.sha256)
        return AdapterResult(
            status=RunStatus.OK,
            findings=findings,
            artifacts=list(ctx.stored),
            stats={"services": len(summary["services"])},
        )
