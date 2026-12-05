"""Shared helpers for infrastructure adapters (domain and IP seeds)."""

from __future__ import annotations

import ipaddress
from typing import Any

from lynxgaze.domain import EntityType, RelationshipType


def normalize_host(name: str) -> str:
    return name.strip().rstrip(".").lower()


def in_domain(host: str, domain: str) -> bool:
    """True for the domain itself and its subdomains."""
    host, domain = normalize_host(host), normalize_host(domain)
    return host == domain or host.endswith("." + domain)


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def relation(
    rel: RelationshipType, entity_type: EntityType, key: str, display: str | None = None
) -> dict[str, Any]:
    """A typed relation from a finding's entity to another entity (see correlate)."""
    return {
        "type": str(rel),
        "entity_type": str(entity_type),
        "key": key,
        "display": display or key,
    }
