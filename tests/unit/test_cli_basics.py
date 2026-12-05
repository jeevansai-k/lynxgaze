from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from lynxgaze.cli import app

runner = CliRunner()


def _cfg(tmp_path: Path, extra: str = "") -> Path:
    cfg = tmp_path / "lynxgaze.yaml"
    cfg.write_text(f"operator: tester\ndata_dir: {tmp_path / 'data'}\n{extra}")
    return cfg


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "lynxgaze" in result.stdout


def test_init_requires_terms_acceptance_when_not_a_tty(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    result = runner.invoke(app, ["init", "-c", str(cfg)])
    assert result.exit_code != 0
    result = runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"])
    assert result.exit_code == 0, result.output
    assert "Terms accepted" in result.stdout
    verify = runner.invoke(app, ["audit", "verify", "-c", str(cfg)])
    assert verify.exit_code == 0
    log = runner.invoke(app, ["audit", "log", "-c", str(cfg)])
    assert "consent.accept" in log.stdout


def test_write_config_creates_valid_example(tmp_path: Path) -> None:
    target = tmp_path / "example.yaml"
    assert runner.invoke(app, ["init", "--write-config", str(target)]).exit_code == 0
    again = runner.invoke(app, ["init", "--write-config", str(target)])
    assert again.exit_code != 0
    # The example must load cleanly.
    result = runner.invoke(app, ["scope", "list", "-c", str(target)])
    assert result.exit_code == 0, result.output


def test_classify_outputs_json() -> None:
    result = runner.invoke(app, ["classify", "Alice@Example.com"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["type"] == "email"
    bad = runner.invoke(app, ["classify", "--", "-rf"])
    assert bad.exit_code != 0


def test_scope_check_exit_codes(tmp_path: Path) -> None:
    cfg = _cfg(
        tmp_path,
        "scope:\n  scopes:\n    - name: acme\n      authorization_ref: T-1\n"
        "      domains: [example.com]\n",
    )
    ok = runner.invoke(app, ["scope", "check", "a.example.com", "-c", str(cfg)])
    assert ok.exit_code == 0, ok.output
    assert json.loads(ok.stdout)["scope"] == "acme"
    refused = runner.invoke(app, ["scope", "check", "example.org", "-c", str(cfg)])
    assert refused.exit_code == 1
