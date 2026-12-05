from __future__ import annotations

from collections import Counter

import pytest

from lynxgaze.adapters.sherlock import (
    CLAIMED_CONFIDENCE,
    SherlockAdapter,
    filter_csv,
    mostly_inconclusive,
    parse_csv,
)
from lynxgaze.config import AdapterSettings, SandboxSettings
from lynxgaze.domain import Polarity
from lynxgaze.guardrails.sensitive import SensitivePolicy
from lynxgaze.sandbox import Sandbox

from ..fakes import SHERLOCK_CSV


def test_parses_recorded_output() -> None:
    findings, stats = parse_csv(SHERLOCK_CSV.read_text(), "a" * 64)
    by_polarity = Counter(f.polarity for f in findings)
    # Recorded run: 160 Claimed (one of them on 7Cups, an emotional-support
    # platform that the sensitive-data policy withholds), 265 Available (75 of them
    # with a blocking HTTP status such as 403), 37 Unknown/Illegal/WAF.
    assert by_polarity[Polarity.POSITIVE] == 159
    assert stats["withheld_sensitive"] == 1
    assert by_polarity[Polarity.NEGATIVE] == 265 - 75
    assert by_polarity[Polarity.INCONCLUSIVE] == 37 + 75
    assert stats["rows"] == 462
    assert stats["status_claimed"] == 160
    assert stats["blocked_suspected"] == 75
    found = next(f for f in findings if f.attributes["site"] == "DailyMotion")
    assert found.polarity is Polarity.POSITIVE
    assert found.entity_key == "dailymotion.com/mozilla"
    assert found.confidence == CLAIMED_CONFIDENCE
    assert found.artifact_sha256 == "a" * 64
    assert (found.artifact_locator or "").startswith("csv:line=")


def test_blocked_requests_are_not_evidence_of_absence() -> None:
    findings, _ = parse_csv(SHERLOCK_CSV.read_text())
    # GitHub answered 403 and Sherlock printed "Available"; the account exists.
    github = next(f for f in findings if f.attributes["site"] == "GitHub")
    assert github.polarity is Polarity.INCONCLUSIVE
    assert github.attributes["blocked_suspected"] is True


def test_negative_findings_carry_no_confidence() -> None:
    findings, _ = parse_csv(SHERLOCK_CSV.read_text())
    assert all(f.confidence == 0 for f in findings if f.polarity is not Polarity.POSITIVE)


def test_format_drift_is_detected() -> None:
    with pytest.raises(ValueError, match="missing columns"):
        parse_csv("site,found\nGitHub,yes\n")


def test_argv_is_safe_and_reproducible() -> None:
    adapter = SherlockAdapter(
        AdapterSettings(options={"site_timeout": 7, "sites": ["GitHub"]}),
        Sandbox(SandboxSettings()),
    )
    argv = adapter.build_argv("/bin/sherlock", "mozilla", "/tmp/out")
    assert argv[-2:] == ["--", "mozilla"]
    assert "--local" in argv
    assert argv[argv.index("--timeout") + 1] == "7"
    assert argv[argv.index("--site") + 1] == "GitHub"
    assert "--ignore-exclusions" not in argv
    with pytest.raises(ValueError):
        adapter.build_argv("/bin/sherlock", "--help", "/tmp/out")


def _csv(states: list[str]) -> str:
    rows = ["username,name,url_main,url_user,exists,http_status,response_time_s"]
    rows += [
        f"alice,Site{i},https://site{i}.example.com/,https://site{i}.example.com/alice,{st},,"
        for i, st in enumerate(states)
    ]
    return "\n".join(rows) + "\n"


def test_network_failure_is_detected_not_reported_as_success() -> None:
    _, broken = parse_csv(_csv(["Unknown"] * 46 + ["Claimed"] * 4))
    assert mostly_inconclusive(broken)
    _, healthy = parse_csv(SHERLOCK_CSV.read_text())  # 112 of 462 inconclusive
    assert not mostly_inconclusive(healthy)
    _, tiny = parse_csv(_csv(["Unknown"] * 3))  # too few rows to judge
    assert not mostly_inconclusive(tiny)


def test_sensitive_platforms_are_removed_before_storage() -> None:
    text, dropped = filter_csv(SHERLOCK_CSV.read_text(), SensitivePolicy())
    assert dropped == 1
    assert "7cups" not in text.lower()
    assert text.count("\n") == 462  # header + 461 rows
    # Operators can withhold more platforms, never fewer.
    _, more = filter_csv(SHERLOCK_CSV.read_text(), SensitivePolicy(["dailymotion.com"]))
    assert more == 2
