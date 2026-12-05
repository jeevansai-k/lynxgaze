"""Live DNS records for the seed domain or IP (dnspython, ISC licence).

Queries only the seed itself, through the configured resolvers (default: the
system's): A, AAAA, NS, MX, CAA, SOA and TXT for a domain, plus the
``_dmarc`` TXT record; PTR for an IP. Discovered hostnames are never resolved
or contacted by this adapter.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, ClassVar

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename
import dns.version

from lynxgaze.adapters.base import Adapter, RunContext
from lynxgaze.adapters.infra import normalize_host, relation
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

RECORD_CONFIDENCE = 0.95
DOMAIN_RECORD_TYPES = ("A", "AAAA", "NS", "MX", "CAA", "SOA", "TXT")
_NO_ANSWER = (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers)


def records_to_relations(records: dict[str, list[str]]) -> list[dict[str, Any]]:
    relations = []
    for rtype, values in records.items():
        for value in values:
            if rtype in ("A", "AAAA"):
                relations.append(relation(RelationshipType.RESOLVES_TO, EntityType.IP, value))
            elif rtype == "NS":
                relations.append(
                    relation(
                        RelationshipType.USES_NAMESERVER, EntityType.HOSTNAME, normalize_host(value)
                    )
                )
            elif rtype == "MX":
                host = normalize_host(value.split()[-1])
                if host:  # "0 ." is a null MX: the domain accepts no mail
                    relations.append(
                        relation(RelationshipType.MAIL_HANDLED_BY, EntityType.HOSTNAME, host)
                    )
            elif rtype == "PTR":
                relations.append(
                    relation(
                        RelationshipType.REVERSE_DNS, EntityType.HOSTNAME, normalize_host(value)
                    )
                )
    return relations


class DnsRecordsAdapter(Adapter):
    name: ClassVar[str] = "dnsrecords"
    description: ClassVar[str] = "Live DNS records of the seed domain or IP (dnspython)"
    seed_types = frozenset({SeedType.DOMAIN, SeedType.IP})
    methodology: ClassVar[str] = "dns"

    def resolver(self) -> dns.asyncresolver.Resolver:
        resolver = dns.asyncresolver.Resolver()
        servers = [str(s) for s in self.options.get("nameservers") or []]
        if servers:
            resolver.nameservers = servers
        resolver.lifetime = float(self.options.get("lifetime", 5.0))
        return resolver

    async def lookup(self, name: str, rtype: str) -> tuple[list[str], str | None]:
        """(answers, error). NXDOMAIN and empty answers are not errors."""
        try:
            answer = await self.resolver().resolve(name, rtype)
        except _NO_ANSWER:
            return [], None
        except dns.exception.DNSException as exc:
            return [], f"{rtype}: {type(exc).__name__}"
        return sorted(r.to_text() for r in answer), None

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        if seed.type is SeedType.IP:
            queries = [(dns.reversename.from_address(seed.value).to_text(), "PTR")]
            entity_type = EntityType.IP
        else:
            queries = [(seed.value, t) for t in DOMAIN_RECORD_TYPES]
            queries.append((f"_dmarc.{seed.value}", "TXT"))
            entity_type = EntityType.DOMAIN
        answers = await asyncio.gather(*(self.lookup(name, rtype) for name, rtype in queries))
        records: dict[str, list[str]] = {}
        errors = []
        for (name, rtype), (values, error) in zip(queries, answers, strict=True):
            label = "DMARC" if name.startswith("_dmarc.") else rtype
            if values:
                records[label] = values
            if error:
                errors.append(error)

        payload = {"query": seed.value, "records": records, "errors": errors}
        artifact = ctx.store(
            json.dumps(payload, indent=2, sort_keys=True).encode("utf-8"),
            "dns.json",
            "application/json",
        )
        stats = {"record_types": len(records), "errors": len(errors)}
        if errors and len(errors) == len(queries):
            return AdapterResult(
                status=RunStatus.FAILED,
                error="all DNS queries failed: " + ", ".join(errors),
                artifacts=list(ctx.stored),
                stats=stats,
                retryable=True,
            )
        findings = []
        if records:
            findings.append(
                Finding(
                    adapter=self.name,
                    kind=FindingKind.DNS_RECORDS,
                    polarity=Polarity.POSITIVE,
                    entity_type=entity_type,
                    entity_key=seed.value,
                    entity_display=seed.value,
                    confidence=RECORD_CONFIDENCE,
                    attributes={"records": records, "relations": records_to_relations(records)},
                    artifact_sha256=artifact.sha256,
                    artifact_locator="json:$.records",
                )
            )
        return AdapterResult(
            status=RunStatus.PARTIAL if errors else RunStatus.OK,
            findings=findings,
            artifacts=list(ctx.stored),
            error=("some DNS queries failed: " + ", ".join(errors)) if errors else None,
            stats=stats,
        )

    async def health(self) -> HealthReport:
        return HealthReport(
            adapter=self.name, state=HealthState.HEALTHY, tool_version=dns.version.version
        )
