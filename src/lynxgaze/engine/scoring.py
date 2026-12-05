"""Confidence scoring for one entity, from all findings about it.

Model (documented in docs/scoring.md):

1. Each adapter contributes its strongest positive finding (an adapter can report
   the same platform twice, e.g. a user page and a group page).
2. Adapters that share a methodology (Sherlock and Maigret both probe sites for a
   username) are not fully independent: within a methodology the strongest
   adapter counts fully and every further one at ``SAME_METHOD_WEIGHT``.
3. Scores combine as a noisy-OR: ``1 - prod(1 - c_i * w_i)``.
4. A tool that explicitly reports absence (and no presence) contradicts the
   entity: the score is multiplied by ``CONTRADICTION_PENALTY`` and the status is
   ``contested``.
5. Status: ``corroborated`` needs two or more distinct adapters with an exact
   (non-"similar") positive finding; otherwise ``unverified``. Nothing is ever
   confirmed automatically.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from lynxgaze.domain import AssessmentStatus, FindingKind, Polarity

SAME_METHOD_WEIGHT = 0.5
CONTRADICTION_PENALTY = 0.5


@dataclass(frozen=True)
class Evidence:
    adapter: str
    kind: FindingKind
    polarity: Polarity
    confidence: float


@dataclass(frozen=True)
class Assessment:
    score: float
    status: AssessmentStatus
    sources: tuple[str, ...]
    contradicted_by: tuple[str, ...]


def assess(evidence: Iterable[Evidence], methodology: Mapping[str, str]) -> Assessment | None:
    """Return the assessment, or None when there is no positive evidence."""
    items = list(evidence)
    positive = [e for e in items if e.polarity is Polarity.POSITIVE]
    if not positive:
        return None

    best: dict[str, float] = {}
    exact_sources: set[str] = set()
    for e in positive:
        best[e.adapter] = max(best.get(e.adapter, 0.0), e.confidence)
        if e.kind is not FindingKind.SIMILAR_ACCOUNT:
            exact_sources.add(e.adapter)

    by_method: dict[str, list[float]] = defaultdict(list)
    for adapter, conf in best.items():
        by_method[methodology.get(adapter, adapter)].append(conf)

    remaining = 1.0
    for confidences in by_method.values():
        for rank, conf in enumerate(sorted(confidences, reverse=True)):
            weight = 1.0 if rank == 0 else SAME_METHOD_WEIGHT
            remaining *= 1.0 - conf * weight
    score = 1.0 - remaining

    negative_adapters = {e.adapter for e in items if e.polarity is Polarity.NEGATIVE}
    contradicted = tuple(sorted(negative_adapters - set(best)))
    if contradicted:
        score *= CONTRADICTION_PENALTY
        status = AssessmentStatus.CONTESTED
    elif len(exact_sources) >= 2:
        status = AssessmentStatus.CORROBORATED
    else:
        status = AssessmentStatus.UNVERIFIED

    return Assessment(
        score=round(score, 4),
        status=status,
        sources=tuple(sorted(best)),
        contradicted_by=contradicted,
    )
