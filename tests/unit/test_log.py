from __future__ import annotations

import pytest

from lynxgaze.log import REDACTED, redact, redact_text


def test_secret_keys_are_redacted() -> None:
    event = {"event": "x", "api_key": "abc", "headers": {"Authorization": "Bearer t"}}
    out = redact(None, "info", event)
    assert out["api_key"] == REDACTED
    assert out["headers"]["Authorization"] == REDACTED


def test_known_secret_values_and_url_credentials_are_redacted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LYNX_SECRET_VT_API_KEY", "supersecretvalue")
    text = redact_text("calling with supersecretvalue via http://bob:pw@proxy:3128")
    assert "supersecretvalue" not in text
    assert "bob:pw" not in text
    assert REDACTED in text
