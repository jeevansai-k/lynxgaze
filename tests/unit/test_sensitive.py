from __future__ import annotations

from lynxgaze.guardrails.sensitive import SENSITIVE_PLATFORMS, SensitivePolicy


def test_withholds_listed_platforms_and_subdomains() -> None:
    policy = SensitivePolicy()
    assert policy.withholds("xvideos.com")
    assert policy.withholds("forum.7cups.com")
    assert not policy.withholds("github.com")
    assert not policy.withholds("notxvideos.com")


def test_operators_can_add_but_not_remove() -> None:
    policy = SensitivePolicy(["Example.org"])
    assert policy.withholds("example.org")
    assert policy.platforms >= SENSITIVE_PLATFORMS


def test_filter_lines() -> None:
    text = "[+] spotify.com\n[+] xnxx.com\n[-] github.com\n"
    kept, dropped = SensitivePolicy().filter_lines(text)
    assert dropped == 1
    assert kept == "[+] spotify.com\n[-] github.com\n"
