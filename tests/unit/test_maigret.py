from __future__ import annotations

import json
from collections import Counter

import pytest

from lynxgaze.adapters.maigret import (
    CLAIMED_WITH_PROFILE_CONFIDENCE,
    SIMILAR_CONFIDENCE,
    MaigretAdapter,
    filter_report,
    parse_report,
)
from lynxgaze.config import AdapterSettings, SandboxSettings
from lynxgaze.domain import FindingKind, Polarity
from lynxgaze.guardrails.sensitive import SENSITIVE_MAIGRET_TAGS, SensitivePolicy
from lynxgaze.sandbox import Sandbox

from ..fakes import MAIGRET_JSON


def _report() -> dict:
    return json.loads(MAIGRET_JSON.read_text())


def test_parses_recorded_output() -> None:
    findings, stats = parse_report(_report(), "b" * 64)
    assert stats["claimed"] == 48
    assert stats["similar"] == 1
    assert stats["with_profile"] == 21
    assert all(f.polarity is Polarity.POSITIVE for f in findings)
    kinds = Counter(f.kind for f in findings)
    assert kinds[FindingKind.SIMILAR_ACCOUNT] == 1
    similar = next(f for f in findings if f.kind is FindingKind.SIMILAR_ACCOUNT)
    assert similar.confidence == SIMILAR_CONFIDENCE
    disqus = next(f for f in findings if f.attributes["site"] == "Disqus")
    assert disqus.confidence == CLAIMED_WITH_PROFILE_CONFIDENCE
    assert disqus.attributes["profile"]["fullname"] == "MoZilla"
    assert disqus.artifact_locator == 'json:["Disqus"]'


def test_profile_links_become_signals() -> None:
    findings, _ = parse_report(_report())
    twitter = next(f for f in findings if f.attributes["site"] == "Twitter")
    assert "http://mozilla.org" in twitter.attributes["signals"]["links"]


def test_format_drift_is_detected() -> None:
    with pytest.raises(TypeError):
        parse_report([])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        parse_report({"Site": {"status": "Claimed"}})


def test_argv_never_enables_bypass_or_recursion() -> None:
    adapter = MaigretAdapter(AdapterSettings(), Sandbox(SandboxSettings()))
    argv = adapter.build_argv("/bin/maigret", "mozilla", "/tmp/out")
    assert {"--no-recursion", "--no-autoupdate"} <= set(argv)
    assert not {"--cloudflare-bypass", "--permute", "--ai", "--use-disabled-sites"} & set(argv)
    assert argv[-2:] == ["--", "mozilla"]


def test_sensitive_sites_are_excluded_and_filtered() -> None:
    adapter = MaigretAdapter(AdapterSettings(), Sandbox(SandboxSettings()))
    argv = adapter.build_argv("/bin/maigret", "mozilla", "/tmp/out")
    assert set(argv[argv.index("--exclude-tags") + 1].split(",")) == SENSITIVE_MAIGRET_TAGS
    report = _report()
    report["AdultSite"] = {
        "url_main": "https://adult.example.com",
        "url_user": "https://adult.example.com/mozilla",
        "username": "mozilla",
        "status": {"status": "Claimed", "tags": ["porn"], "ids": {}},
    }
    kept, dropped = filter_report(report, SensitivePolicy(["disqus.com"]))
    assert dropped == 2  # tagged site + operator-withheld platform
    assert "AdultSite" not in kept and "Disqus" not in kept
    findings, stats = parse_report(report)  # parse alone also refuses them
    assert stats["withheld_sensitive"] == 1
    assert all(f.attributes["site"] != "AdultSite" for f in findings)
