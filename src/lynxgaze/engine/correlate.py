"""Turn the findings of one scan into assessments and graph relationships.

Pure functions over simple records, so they are easy to test; the orchestrator
persists the output.

Relationships produced:
* seed username -> account: ``handle_found_on`` (one per assessed account).
* account -> url: ``links_to`` for links found on the public profile.
* account -> username: ``mentions_handle`` for other handles on the profile.
  These are never scanned automatically.
* account <-> account: ``shares_attribute`` when two accounts show the same
  profile link, display name or avatar hash. This is a hint for an analyst, never
  a claim that one person owns both.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from itertools import combinations
from typing import Any

from lynxgaze.domain import EntityType, FindingKind, Polarity, RelationshipType
from lynxgaze.engine.normalize import username_key
from lynxgaze.engine.scoring import Assessment, Evidence, assess

# Above this many accounts sharing one value (a generic link such as a platform's
# own homepage), the value is not distinctive and no pairwise edges are made.
MAX_ACCOUNTS_PER_SHARED_VALUE = 12


@dataclass(frozen=True)
class FindingRecord:
    entity_type: EntityType
    entity_key: str
    entity_display: str
    adapter: str
    kind: FindingKind
    polarity: Polarity
    confidence: float
    attributes: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EntityRef:
    type: EntityType
    key: str
    display: str


@dataclass(frozen=True)
class Edge:
    src: EntityRef
    dst: EntityRef
    type: RelationshipType
    confidence: float
    attributes: Mapping[str, Any] = field(default_factory=dict)


@dataclass
class Correlation:
    assessments: dict[EntityRef, Assessment]
    edges: list[Edge]
    extra_entities: list[EntityRef]


def correlate(
    seed: EntityRef, findings: Iterable[FindingRecord], methodology: Mapping[str, str]
) -> Correlation:
    grouped: dict[tuple[EntityType, str], list[FindingRecord]] = defaultdict(list)
    displays: dict[tuple[EntityType, str], str] = {}
    for f in findings:
        k = (f.entity_type, f.entity_key)
        grouped[k].append(f)
        if f.polarity is Polarity.POSITIVE or k not in displays:
            displays[k] = f.entity_display

    assessments: dict[EntityRef, Assessment] = {}
    edges: list[Edge] = []
    extras: dict[tuple[EntityType, str], EntityRef] = {}
    shared: dict[tuple[str, str], set[EntityRef]] = defaultdict(set)

    for (etype, key), items in grouped.items():
        result = assess(
            (Evidence(f.adapter, f.kind, f.polarity, f.confidence) for f in items), methodology
        )
        if result is None:
            continue
        ref = EntityRef(etype, key, displays[(etype, key)])
        assessments[ref] = result
        if etype is EntityType.ACCOUNT:
            link = (
                RelationshipType.REGISTERED_ON
                if seed.type is EntityType.EMAIL
                else RelationshipType.HANDLE_FOUND_ON
            )
            edges.append(Edge(seed, ref, link, result.score))
        for f in items:
            if f.polarity is not Polarity.POSITIVE:
                continue
            signals = f.attributes.get("signals") or {}
            for link in signals.get("links", []):
                url = extras.setdefault(
                    (EntityType.URL, link), EntityRef(EntityType.URL, link, link)
                )
                edges.append(
                    Edge(ref, url, RelationshipType.LINKS_TO, f.confidence, {"via": f.adapter})
                )
                shared[("link", link)].add(ref)
            for handle in signals.get("handles", []):
                hkey = username_key(handle)
                if hkey == seed.key:
                    continue
                target = extras.setdefault(
                    (EntityType.USERNAME, hkey), EntityRef(EntityType.USERNAME, hkey, handle)
                )
                edges.append(
                    Edge(
                        ref,
                        target,
                        RelationshipType.MENTIONS_HANDLE,
                        f.confidence,
                        {"via": f.adapter},
                    )
                )
            for name in signals.get("names", []):
                shared[("name", " ".join(name.casefold().split()))].add(ref)
            for digest in signals.get("hashes", []):
                shared[("avatar_hash", digest)].add(ref)

    for (attribute, value), refs in sorted(shared.items()):
        if not 2 <= len(refs) <= MAX_ACCOUNTS_PER_SHARED_VALUE:
            continue
        for a, b in combinations(sorted(refs, key=lambda r: r.key), 2):
            edges.append(
                Edge(
                    a,
                    b,
                    RelationshipType.SHARES_ATTRIBUTE,
                    min(assessments[a].score, assessments[b].score),
                    {"attribute": attribute, "value": value},
                )
            )

    # Deduplicate edges (same src, dst, type and attributes): keep the strongest.
    unique: dict[tuple[Any, ...], Edge] = {}
    for e in edges:
        edge_key = (e.src, e.dst, e.type, tuple(sorted(e.attributes.items())))
        if edge_key not in unique or unique[edge_key].confidence < e.confidence:
            unique[edge_key] = e
    return Correlation(assessments, list(unique.values()), list(extras.values()))
