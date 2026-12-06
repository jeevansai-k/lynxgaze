"""Depth-1 follow-up scans for in-scope infrastructure.

Off by default: an operator opts in per scan (``lynx scan --pivot`` or the
dashboard checkbox). Only domain and IP seeds pivot; person-centric seeds
(username, email, phone, name, image) never do.

The candidates are the domains, hostnames and IP addresses the scan found. A
candidate becomes a follow-up scan only if the policy allows it with the parent
scan's purpose and legal basis **and** it falls in the same authorized scope as
the parent. At most ``pivot.max_children`` are taken, highest score first.
Follow-up scans never pivot again, so the depth is exactly one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from lynxgaze.classify import SeedError, normalize
from lynxgaze.config import Settings
from lynxgaze.domain import EntityType, LegalBasis, ScanStatus, Seed, SeedType
from lynxgaze.guardrails import policy
from lynxgaze.storage.models import Assessment, Entity, RelationshipRow, Scan

PIVOT_SEED_TYPES = frozenset({SeedType.DOMAIN, SeedType.IP})
_CANDIDATES = {
    EntityType.DOMAIN: SeedType.DOMAIN,
    EntityType.HOSTNAME: SeedType.DOMAIN,
    EntityType.IP: SeedType.IP,
}


class PivotError(ValueError):
    pass


@dataclass
class PivotPlan:
    seeds: list[Seed] = field(default_factory=list)
    out_of_scope: int = 0
    over_limit: int = 0


def check_request(seed_type: SeedType, pivot: bool) -> None:
    if pivot and seed_type not in PIVOT_SEED_TYPES:
        raise PivotError("follow-up scans (pivot) apply to domain and IP seeds only")


def _candidates(session: Session, scan_id: str) -> list[tuple[str, str, float]]:
    """(entity type, key, best score) for infrastructure the scan found."""
    types = [str(t) for t in _CANDIDATES]
    scored: dict[tuple[str, str], float] = {}
    rows = session.execute(
        select(Entity.type, Entity.key, Assessment.score)
        .join(Assessment, Assessment.entity_id == Entity.id)
        .where(Assessment.scan_id == scan_id, Entity.type.in_(types))
    )
    for etype, key, score in rows:
        scored[(etype, key)] = max(score, scored.get((etype, key), 0.0))
    linked = session.execute(
        select(Entity.type, Entity.key)
        .join(
            RelationshipRow,
            or_(
                RelationshipRow.src_entity_id == Entity.id,
                RelationshipRow.dst_entity_id == Entity.id,
            ),
        )
        .where(RelationshipRow.scan_id == scan_id, Entity.type.in_(types))
    )
    for etype, key in linked:
        scored.setdefault((etype, key), 0.0)
    return sorted(
        ((etype, key, score) for (etype, key), score in scored.items()),
        key=lambda c: (-c[2], c[0], c[1]),
    )


def plan(
    session: Session,
    settings: Settings,
    scan: Scan,
    *,
    today: date | None = None,
) -> PivotPlan:
    """Follow-up seeds for a finished infrastructure scan."""
    result = PivotPlan()
    seed_type = SeedType(scan.seed_type)
    if seed_type not in PIVOT_SEED_TYPES or scan.parent_scan_id is not None:
        return result
    if scan.status not in (ScanStatus.COMPLETED, ScanStatus.COMPLETED_DEGRADED):
        return result
    seen = {scan.seed_value}
    for etype, key, _score in _candidates(session, scan.id):
        try:
            seed = normalize(key, _CANDIDATES[EntityType(etype)])
        except SeedError:
            continue
        if seed.value in seen:
            continue
        seen.add(seed.value)
        decision = policy.evaluate(
            seed,
            purpose=scan.purpose,
            legal_basis=LegalBasis(scan.legal_basis),
            settings=settings.scope,
            today=today or date.today(),
        )
        if not decision.allowed or decision.scope_name != scan.scope_name:
            result.out_of_scope += 1
            continue
        if len(result.seeds) >= settings.pivot.max_children:
            result.over_limit += 1
            continue
        result.seeds.append(seed)
    return result
