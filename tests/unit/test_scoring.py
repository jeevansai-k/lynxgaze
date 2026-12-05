from __future__ import annotations

import pytest

from lynxgaze.domain import AssessmentStatus, FindingKind, Polarity
from lynxgaze.engine.scoring import Evidence, assess

METHOD = {"sherlock": "username-probe", "maigret": "username-probe", "api": "api-lookup"}
POS, NEG = Polarity.POSITIVE, Polarity.NEGATIVE
ACC, SIM = FindingKind.ACCOUNT_PRESENCE, FindingKind.SIMILAR_ACCOUNT


def test_no_positive_evidence_means_no_assessment() -> None:
    assert assess([Evidence("sherlock", ACC, NEG, 0.0)], METHOD) is None


def test_single_source_is_unverified() -> None:
    a = assess([Evidence("sherlock", ACC, POS, 0.45)], METHOD)
    assert a is not None
    assert a.status is AssessmentStatus.UNVERIFIED
    assert a.score == pytest.approx(0.45)


def test_two_tools_same_method_are_corroborated_with_discount() -> None:
    a = assess([Evidence("sherlock", ACC, POS, 0.45), Evidence("maigret", ACC, POS, 0.5)], METHOD)
    assert a is not None
    assert a.status is AssessmentStatus.CORROBORATED
    # 1 - (1 - 0.5) * (1 - 0.45 * 0.5)
    assert a.score == pytest.approx(0.6125)


def test_independent_methods_count_fully() -> None:
    a = assess([Evidence("sherlock", ACC, POS, 0.45), Evidence("api", ACC, POS, 0.5)], METHOD)
    assert a is not None
    assert a.score == pytest.approx(1 - 0.55 * 0.5)


def test_strongest_finding_per_adapter_is_used() -> None:
    a = assess([Evidence("maigret", ACC, POS, 0.5), Evidence("maigret", ACC, POS, 0.7)], METHOD)
    assert a is not None
    assert a.score == pytest.approx(0.7)
    assert a.status is AssessmentStatus.UNVERIFIED


def test_contradiction_marks_contested_and_halves_score() -> None:
    a = assess([Evidence("maigret", ACC, POS, 0.7), Evidence("sherlock", ACC, NEG, 0.0)], METHOD)
    assert a is not None
    assert a.status is AssessmentStatus.CONTESTED
    assert a.contradicted_by == ("sherlock",)
    assert a.score == pytest.approx(0.35)


def test_similar_results_never_corroborate() -> None:
    a = assess([Evidence("maigret", SIM, POS, 0.15), Evidence("sherlock", ACC, POS, 0.45)], METHOD)
    assert a is not None
    assert a.status is AssessmentStatus.UNVERIFIED
