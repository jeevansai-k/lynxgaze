from __future__ import annotations

from lynxgaze.domain import AssessmentStatus, EntityType, FindingKind, Polarity, RelationshipType
from lynxgaze.engine.correlate import (
    MAX_ACCOUNTS_PER_SHARED_VALUE,
    EntityRef,
    FindingRecord,
    correlate,
)

SEED = EntityRef(EntityType.USERNAME, "alice", "alice")
METHOD = {"a": "probe", "b": "probe"}


def rec(
    adapter: str, platform: str, polarity: Polarity = Polarity.POSITIVE, **signals: list[str]
) -> FindingRecord:
    return FindingRecord(
        entity_type=EntityType.ACCOUNT,
        entity_key=f"{platform}/alice",
        entity_display=f"alice @ {platform}",
        adapter=adapter,
        kind=FindingKind.ACCOUNT_PRESENCE,
        polarity=polarity,
        confidence=0.5 if polarity is Polarity.POSITIVE else 0.0,
        attributes={"signals": signals} if signals else {},
    )


def _edges(result, etype: RelationshipType):  # type: ignore[no-untyped-def]
    return [e for e in result.edges if e.type is etype]


def test_seed_links_to_each_assessed_account_only() -> None:
    result = correlate(
        SEED, [rec("a", "x.com"), rec("b", "x.com"), rec("a", "y.com", Polarity.NEGATIVE)], METHOD
    )
    assert {r.key for r in result.assessments} == {"x.com/alice"}
    assert (
        result.assessments[next(iter(result.assessments))].status is AssessmentStatus.CORROBORATED
    )
    found_on = _edges(result, RelationshipType.HANDLE_FOUND_ON)
    assert [(e.src, e.dst.key) for e in found_on] == [(SEED, "x.com/alice")]


def test_profile_links_and_handles_become_entities() -> None:
    result = correlate(
        SEED,
        [rec("a", "x.com", links=["https://blog.example"], handles=["Alice", "al1ce"])],
        METHOD,
    )
    assert [e.dst.key for e in _edges(result, RelationshipType.LINKS_TO)] == [
        "https://blog.example"
    ]
    # The seed's own handle is not repeated as a mention.
    assert [e.dst.key for e in _edges(result, RelationshipType.MENTIONS_HANDLE)] == ["al1ce"]


def test_shared_attribute_links_accounts() -> None:
    result = correlate(
        SEED,
        [rec("a", "x.com", names=["Alice  Example"]), rec("a", "y.com", names=["alice example"])],
        METHOD,
    )
    shared = _edges(result, RelationshipType.SHARES_ATTRIBUTE)
    assert len(shared) == 1
    assert shared[0].attributes == {"attribute": "name", "value": "alice example"}


def test_non_distinctive_shared_values_are_ignored() -> None:
    many = [
        rec("a", f"site{i}.com", links=["https://common.example"])
        for i in range(MAX_ACCOUNTS_PER_SHARED_VALUE + 1)
    ]
    result = correlate(SEED, many, METHOD)
    assert _edges(result, RelationshipType.SHARES_ATTRIBUTE) == []
