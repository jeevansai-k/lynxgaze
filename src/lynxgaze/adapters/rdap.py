"""RDAP registration data for the seed domain or IP (RFC 9082/9083).

The registry's RDAP server is found through IANA's bootstrap files
(https://data.iana.org/rdap/). No third-party redirector is used.

Data minimization: only the registrar (for domains) or the holding
organization (for IP networks) is kept. Registrant, administrative, technical
and abuse contact cards are dropped before anything is stored, because they can
name private individuals, and the stored evidence is the reduced document.
"""

from __future__ import annotations

import ipaddress
import json
import time
from typing import Any, ClassVar

import httpx

from lynxgaze.adapters.base import Adapter, RunContext
from lynxgaze.adapters.infra import normalize_host, relation
from lynxgaze.config import RateLimitSettings
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    HealthReport,
    HealthState,
    Polarity,
    RelationshipType,
    RunStatus,
    Seed,
    SeedType,
)
from lynxgaze.engine.ratelimit import HostRateLimiter
from lynxgaze.netguard import get_following_safe_redirects

BOOTSTRAP = {
    "dns": "https://data.iana.org/rdap/dns.json",
    "ipv4": "https://data.iana.org/rdap/ipv4.json",
    "ipv6": "https://data.iana.org/rdap/ipv6.json",
}
BOOTSTRAP_TTL_SECONDS = 24 * 3600
REGISTRATION_CONFIDENCE = 0.95
_KEPT_ROLES = {"registrar"}
_EVENTS = {"registration": "created", "expiration": "expires", "last changed": "updated"}


def _vcard_value(entity: dict[str, Any], prop: str) -> str | None:
    vcard = entity.get("vcardArray")
    if not (isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list)):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == prop:
            return str(item[3])
    return None


def _entities(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Top-level and nested entities."""
    found = []
    stack = list(doc.get("entities") or [])
    while stack:
        entity = stack.pop()
        if isinstance(entity, dict):
            found.append(entity)
            stack.extend(entity.get("entities") or [])
    return found


def _is_organization(entity: dict[str, Any]) -> bool:
    return _vcard_value(entity, "kind") == "org"


def minimize(doc: dict[str, Any], kind: str) -> tuple[dict[str, Any], int]:
    """Keep registration facts; drop contact cards that may describe people."""
    keep = (
        "objectClassName",
        "handle",
        "ldhName",
        "unicodeName",
        "status",
        "events",
        "secureDNS",
        "port43",
        "name",
        "type",
        "country",
        "startAddress",
        "endAddress",
        "ipVersion",
        "parentHandle",
        "cidr0_cidrs",
    )
    out: dict[str, Any] = {k: doc[k] for k in keep if k in doc}
    if "nameservers" in doc:
        out["nameservers"] = [
            {"ldhName": ns.get("ldhName")} for ns in doc["nameservers"] if isinstance(ns, dict)
        ]
    kept, dropped = [], 0
    for entity in _entities(doc):
        roles = set(entity.get("roles") or [])
        allowed = bool(roles & _KEPT_ROLES) or (
            kind == "ip" and "registrant" in roles and _is_organization(entity)
        )
        if not allowed:
            dropped += 1
            continue
        kept.append(
            {
                "roles": sorted(roles),
                "handle": entity.get("handle"),
                "fn": _vcard_value(entity, "fn"),
                "publicIds": entity.get("publicIds") or [],
            }
        )
    out["entities"] = kept
    return out, dropped


def _events(doc: dict[str, Any]) -> dict[str, str]:
    result = {}
    for event in doc.get("events") or []:
        name = _EVENTS.get(str(event.get("eventAction", "")).lower())
        if name and event.get("eventDate"):
            result[name] = str(event["eventDate"])
    return result


def domain_findings(doc: dict[str, Any], domain: str, sha: str | None) -> list[Finding]:
    registrar = next((e for e in doc.get("entities", []) if "registrar" in e["roles"]), None)
    nameservers = sorted(
        normalize_host(ns["ldhName"]) for ns in doc.get("nameservers", []) if ns.get("ldhName")
    )
    relations = [
        relation(RelationshipType.USES_NAMESERVER, EntityType.HOSTNAME, ns) for ns in nameservers
    ]
    attrs: dict[str, Any] = {
        "status": doc.get("status") or [],
        "nameservers": nameservers,
        "dnssec": (doc.get("secureDNS") or {}).get("delegationSigned"),
        **_events(doc),
    }
    if registrar and registrar.get("fn"):
        attrs["registrar"] = registrar["fn"]
        iana = [p.get("identifier") for p in registrar["publicIds"] if "IANA" in str(p.get("type"))]
        if iana:
            attrs["registrar_iana_id"] = iana[0]
        relations.append(
            relation(RelationshipType.REGISTERED_WITH, EntityType.ORGANIZATION, registrar["fn"])
        )
    attrs["relations"] = relations
    return [
        Finding(
            adapter=RdapAdapter.name,
            kind=FindingKind.REGISTRATION,
            polarity=Polarity.POSITIVE,
            entity_type=EntityType.DOMAIN,
            entity_key=domain,
            entity_display=domain,
            confidence=REGISTRATION_CONFIDENCE,
            attributes=attrs,
            artifact_sha256=sha,
            artifact_locator="json:$",
        )
    ]


def _cidrs(doc: dict[str, Any]) -> list[str]:
    cidrs = []
    for c in doc.get("cidr0_cidrs") or []:
        prefix = c.get("v4prefix") or c.get("v6prefix")
        if prefix and c.get("length") is not None:
            cidrs.append(f"{prefix}/{c['length']}")
    if not cidrs and doc.get("startAddress") and doc.get("endAddress"):
        start = ipaddress.ip_address(doc["startAddress"])
        end = ipaddress.ip_address(doc["endAddress"])
        cidrs = [str(n) for n in ipaddress.summarize_address_range(start, end)]
    return cidrs


def ip_findings(doc: dict[str, Any], ip: str, sha: str | None) -> list[Finding]:
    cidrs = _cidrs(doc)
    org = next(
        (e["fn"] for e in doc.get("entities", []) if "registrant" in e["roles"] and e["fn"]), None
    )
    attrs: dict[str, Any] = {
        "network_name": doc.get("name"),
        "handle": doc.get("handle"),
        "country": doc.get("country"),
        "network_type": doc.get("type"),
        "cidrs": cidrs,
        "organization": org,
        **_events(doc),
        "relations": [
            relation(RelationshipType.IN_NETBLOCK, EntityType.NETBLOCK, c) for c in cidrs
        ],
    }
    findings = [
        Finding(
            adapter=RdapAdapter.name,
            kind=FindingKind.REGISTRATION,
            polarity=Polarity.POSITIVE,
            entity_type=EntityType.IP,
            entity_key=ip,
            entity_display=ip,
            confidence=REGISTRATION_CONFIDENCE,
            attributes=attrs,
            artifact_sha256=sha,
            artifact_locator="json:$",
        )
    ]
    if org:
        for cidr in cidrs:
            findings.append(
                Finding(
                    adapter=RdapAdapter.name,
                    kind=FindingKind.REGISTRATION,
                    polarity=Polarity.POSITIVE,
                    entity_type=EntityType.NETBLOCK,
                    entity_key=cidr,
                    entity_display=f"{cidr} ({doc.get('name') or doc.get('handle') or ''})".strip(),
                    confidence=REGISTRATION_CONFIDENCE,
                    attributes={
                        "relations": [
                            relation(RelationshipType.ALLOCATED_TO, EntityType.ORGANIZATION, org)
                        ]
                    },
                    artifact_sha256=sha,
                    artifact_locator="json:$",
                )
            )
    return findings


def find_service(bootstrap: dict[str, Any], kind: str, value: str) -> str | None:
    """Base URL of the RDAP service for a domain or IP, from an IANA bootstrap file."""
    if kind == "dns":
        labels = value.split(".")
        best: tuple[int, str] | None = None
        for entries, urls in bootstrap.get("services", []):
            for entry in entries:
                n = len(entry.split("."))
                if labels[-n:] == entry.split(".") and (best is None or n > best[0]):
                    best = (n, urls[0])
        return best[1] if best else None
    address = ipaddress.ip_address(value)
    match: tuple[int, str] | None = None
    for entries, urls in bootstrap.get("services", []):
        for entry in entries:
            network = ipaddress.ip_network(entry, strict=False)
            better = match is None or network.prefixlen > match[0]
            if address.version == network.version and address in network and better:
                match = (network.prefixlen, urls[0])
    return match[1] if match else None


class RdapAdapter(Adapter):
    name: ClassVar[str] = "rdap"
    description: ClassVar[str] = "Registrar, dates and network blocks from RDAP (contacts dropped)"
    seed_types = frozenset({SeedType.DOMAIN, SeedType.IP})
    methodology: ClassVar[str] = "rdap"
    #: Tests inject a mock transport here.
    transport: httpx.AsyncBaseTransport | None = None
    _bootstrap_cache: ClassVar[dict[str, tuple[float, dict[str, Any]]]] = {}

    async def _get(
        self, client: httpx.AsyncClient, limiter: HostRateLimiter, url: str
    ) -> httpx.Response:
        # Registries redirect between each other; every hop must be https to a
        # public host (no internal network, no cloud metadata service).
        response = await get_following_safe_redirects(client, url, on_request=limiter.acquire)
        if response.status_code == 429:
            retry = response.headers.get("retry-after", "")
            limiter.pause(url, float(retry) if retry.isdigit() else 60.0)
        return response

    async def _bootstrap(
        self, client: httpx.AsyncClient, limiter: HostRateLimiter, kind: str
    ) -> dict[str, Any]:
        cached = self._bootstrap_cache.get(kind)
        if cached and time.time() - cached[0] < BOOTSTRAP_TTL_SECONDS:
            return cached[1]
        response = await self._get(client, limiter, BOOTSTRAP[kind])
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        self._bootstrap_cache[kind] = (time.time(), data)
        return data

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        limiter = ctx.rate_limiter or HostRateLimiter(RateLimitSettings())
        if seed.type is SeedType.DOMAIN:
            kind, path = "dns", f"domain/{seed.value}"
        else:
            kind = "ipv4" if ipaddress.ip_address(seed.value).version == 4 else "ipv6"
            path = f"ip/{seed.value}"
        headers = {"Accept": "application/rdap+json"}
        timeout = float(self.options.get("timeout", 20))
        async with httpx.AsyncClient(
            transport=self.transport, timeout=timeout, headers=headers, follow_redirects=False
        ) as client:
            try:
                bootstrap = await self._bootstrap(client, limiter, kind)
                base = find_service(bootstrap, kind, seed.value)
                if base is None:
                    return AdapterResult(
                        status=RunStatus.OK,
                        error=f"no RDAP service is registered for {seed.value}",
                        stats={"no_service": 1},
                    )
                url = base.rstrip("/") + "/" + path
                response = await self._get(client, limiter, url)
            except httpx.HTTPError as exc:
                return AdapterResult(
                    status=RunStatus.FAILED, error=f"RDAP request failed: {exc}", retryable=True
                )
        if response.status_code == 404:
            return AdapterResult(status=RunStatus.OK, stats={"not_found": 1})
        if response.status_code != 200:
            return AdapterResult(
                status=RunStatus.FAILED,
                error=f"RDAP server answered HTTP {response.status_code}",
                retryable=response.status_code in (429, 500, 502, 503, 504),
            )
        try:
            doc = response.json()
        except json.JSONDecodeError as exc:
            return AdapterResult(status=RunStatus.FAILED, error=f"RDAP answer is not JSON: {exc}")
        reduced, dropped = minimize(doc, "domain" if kind == "dns" else "ip")
        reduced["source"] = url
        artifact = ctx.store(
            json.dumps(reduced, indent=2, sort_keys=True).encode("utf-8"),
            "rdap.json",
            "application/rdap+json",
        )
        findings = (
            domain_findings(reduced, seed.value, artifact.sha256)
            if kind == "dns"
            else ip_findings(reduced, seed.value, artifact.sha256)
        )
        return AdapterResult(
            status=RunStatus.OK,
            findings=findings,
            artifacts=list(ctx.stored),
            stats={"contacts_dropped": dropped},
        )

    async def health(self) -> HealthReport:
        return HealthReport(adapter=self.name, state=HealthState.HEALTHY, tool_version="rfc9083")
