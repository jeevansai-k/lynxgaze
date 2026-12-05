"""Scan policy: scope matching and per-seed-type rules.

Rules:
* Infrastructure seeds (domain, ip, url) must fall inside an active scope. With
  ``scope.enforcement: permissive`` an out-of-scope seed is allowed but flagged.
  With legal basis ``authorized_engagement`` a scope match is always required.
* Person-centric seeds (username, email, phone, name, image) cannot be matched to a
  scope, so they require a written purpose and a legal basis instead. They never
  trigger automatic follow-up scans.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import date
from urllib.parse import urlsplit

from lynxgaze.config import ScopeDefinition, ScopeSettings
from lynxgaze.domain import LegalBasis, Seed, SeedType

MIN_PURPOSE_LENGTH = 10


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    scope_name: str | None = None
    reason: str | None = None
    warning: str | None = None


def _domain_in(host: str, domains: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def _ip_in(value: str, scope: ScopeDefinition) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip.version == net.version and ip in net for net in scope.cidrs)


def active_scopes(settings: ScopeSettings, today: date) -> list[ScopeDefinition]:
    return [s for s in settings.scopes if s.valid_until is None or s.valid_until >= today]


def match_scope(seed: Seed, scopes: list[ScopeDefinition]) -> ScopeDefinition | None:
    for scope in scopes:
        if seed.type is SeedType.DOMAIN and _domain_in(seed.value, scope.domains):
            return scope
        if seed.type is SeedType.IP and _ip_in(seed.value, scope):
            return scope
        if seed.type is SeedType.URL:
            host = urlsplit(seed.value).hostname or ""
            if _domain_in(host, scope.domains) or _ip_in(host, scope):
                return scope
        if seed.type is SeedType.EMAIL:
            domain = seed.value.rsplit("@", 1)[-1]
            if _domain_in(domain, scope.email_domains):
                return scope
    return None


def evaluate(
    seed: Seed,
    *,
    purpose: str,
    legal_basis: LegalBasis,
    settings: ScopeSettings,
    today: date,
) -> PolicyDecision:
    if len(purpose.strip()) < MIN_PURPOSE_LENGTH:
        return PolicyDecision(
            False, reason=f"a purpose of at least {MIN_PURPOSE_LENGTH} characters is required"
        )

    scope = match_scope(seed, active_scopes(settings, today))
    scope_name = scope.name if scope else None

    if seed.type.is_infrastructure:
        if scope is not None:
            return PolicyDecision(True, scope_name=scope_name)
        if legal_basis is LegalBasis.AUTHORIZED_ENGAGEMENT:
            return PolicyDecision(
                False,
                reason="legal basis 'authorized_engagement' needs the target inside a "
                "configured, unexpired scope",
            )
        if settings.enforcement == "strict":
            return PolicyDecision(
                False,
                reason=f"{seed.type.value} {seed.value!r} is outside every active scope; add it "
                "to a scope in the config, or set scope.enforcement to 'permissive'",
            )
        return PolicyDecision(
            True, warning=f"{seed.type.value} {seed.value!r} is outside every active scope"
        )

    return PolicyDecision(True, scope_name=scope_name)
