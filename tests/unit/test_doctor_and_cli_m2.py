"""`lynx doctor`, `purge`, `forget`, breaker reset and pinned tool versions."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from sqlalchemy import text
from typer.testing import CliRunner

from lynxgaze.adapters.base import SubprocessAdapter
from lynxgaze.adapters.registry import BUILTIN_ADAPTERS
from lynxgaze.cli import app
from lynxgaze.config import load_settings
from lynxgaze.storage.db import Database

from ..fakes import (
    fake_amass,
    fake_exiftool,
    fake_holehe,
    fake_maigret,
    fake_sherlock,
    fake_theharvester,
    write_script,
)

ROOT = Path(__file__).resolve().parents[2]
runner = CliRunner()


def _config(tmp_path: Path, tools_bin: Path, extra: str = "") -> Path:
    cfg = tmp_path / "lynxgaze.yaml"
    cfg.write_text(
        f"operator: tester\ndata_dir: {tmp_path / 'data'}\n"
        f"sandbox:\n  tools_bin_dirs: [{tools_bin}]\n"
        f"adapters:\n  sherlock:\n    binary: {tools_bin / 'sherlock'}\n"
        f"  maigret:\n    binary: {tools_bin / 'maigret'}\n"
        f"  holehe:\n    binary: {tools_bin / 'holehe'}\n"
        f"  amass:\n    binary: {tools_bin / 'amass'}\n"
        f"  theHarvester:\n    binary: {tools_bin / 'theHarvester'}\n{extra}"
    )
    return cfg


def _doctor(cfg: Path) -> tuple[int, dict[str, dict[str, str]]]:
    result = runner.invoke(app, ["doctor", "-c", str(cfg), "--json"])
    return result.exit_code, {c["name"]: c for c in json.loads(result.stdout)}


def test_doctor_passes_on_a_healthy_install(tmp_path: Path, tools_bin: Path) -> None:
    fake_sherlock(tools_bin)
    fake_maigret(tools_bin)
    fake_holehe(tools_bin)
    fake_amass(tools_bin)
    fake_theharvester(tools_bin)
    fake_exiftool(tools_bin)
    cfg = _config(tmp_path, tools_bin)
    runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"])
    code, checks = _doctor(cfg)
    assert code == 0
    for name in (
        "config",
        "data directory",
        "database",
        "audit log",
        "terms",
        "retention",
        "tool sherlock",
        "tool maigret",
        "tool holehe",
        "tool phoneinfo",
        "tool whatsmyname",
        "tool amass",
        "tool theHarvester",
        "tool dnsrecords",
        "tool rdap",
        "tool shodan",
        "tool censys",
        "tool virustotal",
        "tool tineye",
        "tool exiftool",
    ):
        assert checks[name]["status"] == "PASS", checks[name]
    assert "0.16.2" in checks["tool sherlock"]["detail"]


def test_doctor_fails_on_broken_audit_chain_and_missing_tool(
    tmp_path: Path, tools_bin: Path
) -> None:
    fake_maigret(tools_bin)  # sherlock missing
    cfg = _config(tmp_path, tools_bin)
    runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"])
    db = Database(load_settings(cfg).resolved_database_url)
    with db.engine.begin() as conn:
        conn.execute(text("UPDATE audit_event SET actor='mallory'"))
    db.dispose()
    code, checks = _doctor(cfg)
    assert code == 1
    assert checks["audit log"]["status"] == "FAIL"
    assert checks["tool sherlock"]["status"] == "FAIL"
    human = runner.invoke(app, ["doctor", "-c", str(cfg)])
    assert "FAIL" in human.stdout and human.exit_code == 1


def test_doctor_warns_on_unpinned_tool_version(tmp_path: Path, tools_bin: Path) -> None:
    write_script(tools_bin / "sherlock", "print('Sherlock v0.17.0')\n")
    fake_maigret(tools_bin)
    cfg = _config(tmp_path, tools_bin)
    runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"])
    _, checks = _doctor(cfg)
    assert checks["tool sherlock"]["status"] == "WARN"
    assert "tested with 0.16.2" in checks["tool sherlock"]["detail"]


def test_pinned_versions_match_tool_locks() -> None:
    for cls in BUILTIN_ADAPTERS:
        if not issubclass(cls, SubprocessAdapter):
            continue  # libraries and datasets are pinned elsewhere (uv.lock, data.lock)
        binaries = (ROOT / "tools" / "binaries.lock").read_text()
        if f"\n{cls.name} " in binaries:
            assert f"/v{cls.pinned_version}/" in binaries, cls.name  # release URL pins the version
            continue
        perl = (ROOT / "tools" / "perl.lock").read_text()
        if f"\n{cls.name} " in perl:
            assert f"-{cls.pinned_version}/" in perl, cls.name  # archive name pins the version
            continue
        if (ROOT / "tools" / f"{cls.name}.src").exists():
            continue  # pinned to a git commit; see test_tool_sources_are_commit_pinned
        spec = (ROOT / "tools" / f"{cls.name}.in").read_text().strip()
        version = spec.split("==")[1]
        assert cls.pinned_version == version, cls.name
        lock = (ROOT / "tools" / f"{cls.name}.txt").read_text()
        assert f"=={version} " in lock or f"=={version}\n" in lock


def test_purge_and_forget_commands(tmp_path: Path, tools_bin: Path) -> None:
    fake_sherlock(tools_bin)
    fake_maigret(tools_bin)
    cfg = _config(tmp_path, tools_bin, "retention_days: 1\n")
    runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"])
    scan = runner.invoke(
        app,
        [
            "scan",
            "mozilla",
            "-c",
            str(cfg),
            "-p",
            "purge command test",
            "-l",
            "other",
            "-f",
            "json",
        ],
    )
    assert scan.exit_code == 0, scan.output

    nothing = runner.invoke(app, ["purge", "-c", str(cfg)])
    assert "deleted: 0 scan(s)" in nothing.stdout

    refused = runner.invoke(app, ["forget", "mozilla", "-c", str(cfg)])
    assert refused.exit_code != 0 and "--yes" in refused.output
    dry = runner.invoke(app, ["forget", "mozilla", "-c", str(cfg), "--dry-run"])
    assert "would delete: 1 scan(s)" in dry.stdout
    done = runner.invoke(app, ["forget", "mozilla", "-c", str(cfg), "--yes"])
    assert done.exit_code == 0, done.output
    assert "deleted: 1 scan(s)" in done.stdout
    again = runner.invoke(app, ["forget", "mozilla", "-c", str(cfg), "--yes"])
    assert "nothing stored" in again.stdout
    log = runner.invoke(app, ["audit", "log", "-c", str(cfg), "--limit", "50"])
    assert "data.forget" in log.stdout and '"[erased]"' in log.stdout
    assert runner.invoke(app, ["audit", "verify", "-c", str(cfg)]).exit_code == 0


def test_tools_command_resets_breaker(tmp_path: Path, tools_bin: Path) -> None:
    fake_sherlock(tools_bin)
    fake_maigret(tools_bin)
    cfg = _config(tmp_path, tools_bin)
    result = runner.invoke(app, ["tools", "-c", str(cfg), "--reset-breaker", "all"])
    assert result.exit_code == 0
    assert "circuit=closed" in result.stdout
    bad = runner.invoke(app, ["tools", "-c", str(cfg), "--reset-breaker", "nope"])
    assert bad.exit_code != 0


def test_tools_shows_unconfigured_api_tools_and_the_seed_types_they_run_on(
    tmp_path: Path, tools_bin: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LYNX_SECRET_SHODAN_API_KEY", raising=False)

    def rows(cfg: Path) -> dict[str, str]:
        result = runner.invoke(app, ["tools", "-c", str(cfg)])
        assert result.exit_code == 0, result.output
        return {line.split()[0]: line for line in result.stdout.splitlines()}

    default = rows(_config(tmp_path, tools_bin))
    assert "not_configured" in default["shodan"] and "[ip]" in default["shodan"]
    opted_in = rows(
        _config(tmp_path, tools_bin, "  shodan:\n    options:\n      domain_lookup: true\n")
    )
    assert "[domain,ip]" in opted_in["shodan"]
    # Columns line up whatever the longest name or state is.
    assert len({line.index("circuit=") for line in default.values()}) == 1


def test_default_export_skips_pdf_when_unavailable(
    tmp_path: Path, tools_bin: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_sherlock(tools_bin)
    fake_maigret(tools_bin)
    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        f"operator: t\ndata_dir: {tmp_path / 'data'}\nsandbox:\n  tools_bin_dirs: [{tools_bin}]\n"
        f"adapters:\n  sherlock:\n    binary: {tools_bin / 'sherlock'}\n"
        f"  maigret:\n    binary: {tools_bin / 'maigret'}\n"
    )
    runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"])
    monkeypatch.setitem(sys.modules, "weasyprint", None)
    args = [
        "scan",
        "mozilla",
        "-c",
        str(cfg),
        "-p",
        "pdf fallback test",
        "-l",
        "other",
        "--out",
        str(tmp_path / "o"),
    ]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "PDF skipped" in result.output
    assert sorted(p.suffix for p in (tmp_path / "o").iterdir()) == [".graphml", ".html", ".json"]
    explicit = runner.invoke(app, [*args[:-2], "-f", "pdf"])
    assert explicit.exit_code != 0


def test_tool_sources_are_commit_pinned() -> None:
    import re

    for src in (ROOT / "tools").glob("*.src"):
        lines = [ln for ln in src.read_text().splitlines() if ln and not ln.startswith("#")]
        assert len(lines) == 1
        assert re.fullmatch(r"git\+https://github\.com/[\w.-]+/[\w.-]+@[0-9a-f]{40}", lines[0])
        assert lines[0] in (ROOT / "tools" / f"{src.stem}.in").read_text()
