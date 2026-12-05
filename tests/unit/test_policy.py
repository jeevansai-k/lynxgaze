from __future__ import annotations

from datetime import date

import pytest

from lynxgaze.classify import normalize
from lynxgaze.config import ScopeDefinition, ScopeSettings
from lynxgaze.domain import LegalBasis, SeedType
from lynxgaze.guardrails.policy import evaluate

TODAY = date(2026, 12, 5)
SCOPE = ScopeDefinition(
    name="acme",
    authorization_ref="SOW-1",
    valid_until=date(2027, 1, 1),
    domains=["example.com"],
    cidrs=["203.0.113.0/24"],  # type: ignore[list-item]
    email_domains=["example.com"],
)
EXPIRED = ScopeDefinition(
    name="old", authorization_ref="SOW-0", valid_until=date(2026, 1, 1), domains=["example.net"]
)
PURPOSE = "external attack surface review"


def _eval(
    raw: str, t: SeedType, enforcement: str = "strict", basis: LegalBasis = LegalBasis.OWN_ASSETS
):
    settings = ScopeSettings(enforcement=enforcement, scopes=[SCOPE, EXPIRED])  # type: ignore[arg-type]
    return evaluate(
        normalize(raw, t), purpose=PURPOSE, legal_basis=basis, settings=settings, today=TODAY
    )


@pytest.mark.parametrize(
    ("raw", "t"),
    [
        ("example.com", SeedType.DOMAIN),
        ("www.example.com", SeedType.DOMAIN),
        ("203.0.113.9", SeedType.IP),
        ("https://portal.example.com/login", SeedType.URL),
    ],
)
def test_in_scope_infrastructure_allowed(raw: str, t: SeedType) -> None:
    decision = _eval(raw, t)
    assert decision.allowed
    assert decision.scope_name == "acme"


@pytest.mark.parametrize(
    ("raw", "t"),
    [
        ("badexample.com", SeedType.DOMAIN),  # suffix trick must not match
        ("example.net", SeedType.DOMAIN),  # expired scope
        ("198.51.100.1", SeedType.IP),
    ],
)
def test_out_of_scope_infrastructure_refused_when_strict(raw: str, t: SeedType) -> None:
    decision = _eval(raw, t)
    assert not decision.allowed
    assert "outside every active scope" in (decision.reason or "")


def test_permissive_mode_allows_with_warning() -> None:
    decision = _eval("example.org", SeedType.DOMAIN, enforcement="permissive")
    assert decision.allowed
    assert decision.warning


def test_authorized_engagement_always_needs_scope() -> None:
    decision = _eval("example.org", SeedType.DOMAIN, "permissive", LegalBasis.AUTHORIZED_ENGAGEMENT)
    assert not decision.allowed


def test_person_seed_needs_purpose() -> None:
    settings = ScopeSettings()
    seed = normalize("alice", SeedType.USERNAME)
    short = evaluate(
        seed, purpose="x", legal_basis=LegalBasis.OTHER, settings=settings, today=TODAY
    )
    assert not short.allowed
    ok = evaluate(
        seed, purpose=PURPOSE, legal_basis=LegalBasis.OTHER, settings=settings, today=TODAY
    )
    assert ok.allowed


def test_email_in_scope_domain_is_labelled() -> None:
    decision = _eval("security@example.com", SeedType.EMAIL)
    assert decision.allowed
    assert decision.scope_name == "acme"
