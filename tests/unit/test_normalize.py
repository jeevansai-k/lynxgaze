from __future__ import annotations

import pytest

from lynxgaze.engine.normalize import (
    account_key,
    canonical_url,
    parse_list_literal,
    platform_of,
)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("HTTPS://WWW.Example.com/User/", "https://example.com/User"),
        ("http://example.com:80/a#frag", "http://example.com/a"),
        ("https://example.com:8443/a?b=1", "https://example.com:8443/a?b=1"),
    ],
)
def test_canonical_url(url: str, expected: str) -> None:
    assert canonical_url(url) == expected


@pytest.mark.parametrize(
    ("url", "platform"),
    [
        ("https://www.reddit.com/user/x", "reddit.com"),
        ("http://mozilla.weebly.com/", "weebly.com"),
        ("https://gist.github.com/x", "github.com"),
        ("https://news.bbc.co.uk/x", "bbc.co.uk"),
        ("not a url", ""),
    ],
)
def test_platform_is_registrable_domain(url: str, platform: str) -> None:
    assert platform_of(url) == platform


def test_account_key_is_case_insensitive() -> None:
    assert account_key("GitHub.com", "Mozilla") == account_key("github.com", "mozilla")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("['http://a.example', 'http://b.example']", ["http://a.example", "http://b.example"]),
        ('["https://a.example"]', ["https://a.example"]),
        ("https://single.example", ["https://single.example"]),
        (None, []),
        ("", []),
        ("[__import__('os')]", ["[__import__('os')]"]),  # never evaluated as code
    ],
)
def test_parse_list_literal(value: object, expected: list[str]) -> None:
    assert parse_list_literal(value) == expected
