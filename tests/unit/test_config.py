from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from lynxgaze.config import find_config_file, get_secret, load_settings


def test_defaults_without_config_file(tmp_path: Path) -> None:
    s = load_settings()
    assert s.retention_days == 30
    assert s.scope.enforcement == "strict"
    assert set(s.adapters) >= {"sherlock", "maigret"}
    assert s.resolved_database_url.startswith("sqlite:///")


def test_yaml_file_and_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "lynxgaze.yaml"
    cfg.write_text(
        "retention_days: 7\n"
        "scope:\n  enforcement: permissive\n"
        "adapters:\n  sherlock:\n    timeout_seconds: 50\n"
    )
    assert find_config_file() == Path("lynxgaze.yaml")
    s = load_settings()
    assert s.retention_days == 7
    assert s.scope.enforcement == "permissive"
    assert s.adapter("sherlock").timeout_seconds == 50

    monkeypatch.setenv("LYNX_RETENTION_DAYS", "3")
    assert load_settings().retention_days == 3


def test_partial_adapter_config_keeps_the_other_defaults(tmp_path: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("adapters:\n  sherlock:\n    timeout_seconds: 50\n")
    s = load_settings(cfg)
    assert s.adapter("sherlock").timeout_seconds == 50
    assert s.adapter("sherlock").options["site_timeout"] == 20  # default option kept
    assert s.adapter("whatsmyname").enabled is False  # off-by-default survives
    assert s.adapter("maigret").options["top_sites"] == 500


def test_adapter_can_be_enabled_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LYNX_ADAPTERS__WHATSMYNAME__ENABLED", "true")
    s = load_settings()
    assert s.adapter("whatsmyname").enabled is True
    assert s.adapter("whatsmyname").options["max_concurrency"] == 20


def test_explicit_missing_config_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_settings(tmp_path / "nope.yaml")


def test_secret_like_option_in_yaml_is_rejected(tmp_path: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("adapters:\n  maigret:\n    options:\n      api_key: abc\n")
    with pytest.raises(ValidationError, match="looks like a secret"):
        load_settings(cfg)


def test_unknown_top_level_key_is_rejected(tmp_path: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("retention_dayz: 3\n")
    with pytest.raises(ValidationError):
        load_settings(cfg)


def test_secrets_come_from_environment_only(monkeypatch: pytest.MonkeyPatch) -> None:
    assert get_secret("shodan_api_key") is None
    monkeypatch.setenv("LYNX_SECRET_SHODAN_API_KEY", "k-123")
    assert get_secret("shodan_api_key") == "k-123"
    # Secret variables must not break settings loading.
    load_settings()
