from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from lynxgaze.cli import app

from ..fakes import fake_maigret, fake_sherlock

runner = CliRunner()


def _config(tmp_path: Path, tools_bin: Path) -> Path:
    cfg = tmp_path / "lynxgaze.yaml"
    cfg.write_text(
        f"operator: tester\ndata_dir: {tmp_path / 'data'}\n"
        f"sandbox:\n  tools_bin_dirs: [{tools_bin}]\n"
        f"adapters:\n  sherlock:\n    binary: {tools_bin / 'sherlock'}\n"
        f"  maigret:\n    binary: {tools_bin / 'maigret'}\n"
    )
    return cfg


def test_scan_end_to_end_offline(tmp_path: Path, tools_bin: Path) -> None:
    fake_sherlock(tools_bin)
    fake_maigret(tools_bin)
    cfg = _config(tmp_path, tools_bin)
    args = ["scan", "mozilla", "-c", str(cfg), "-p", "CLI end-to-end test run", "-l", "other"]

    refused = runner.invoke(app, args)
    assert refused.exit_code != 0
    assert "lynx init" in refused.output

    assert runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"]).exit_code == 0
    result = runner.invoke(app, [*args, "--out", str(tmp_path / "out")])
    assert result.exit_code == 0, result.output
    assert "completed" in result.stdout
    assert "corroborated" in result.stdout
    report_json = next((tmp_path / "out").glob("*.json"))
    data = json.loads(report_json.read_text())
    assert data["scan"]["purpose"] == "CLI end-to-end test run"

    listed = runner.invoke(app, ["scans", "-c", str(cfg)])
    scan_id = data["scan"]["id"]
    assert scan_id in listed.stdout
    again = runner.invoke(
        app, ["report", scan_id[:8], "-c", str(cfg), "-f", "html", "--out", str(tmp_path / "re")]
    )
    assert again.exit_code == 0, again.output
    assert next((tmp_path / "re").glob("*.html")).is_file()
    assert runner.invoke(app, ["audit", "verify", "-c", str(cfg)]).exit_code == 0


def test_scan_rejects_short_purpose_and_bad_seed(tmp_path: Path, tools_bin: Path) -> None:
    cfg = _config(tmp_path, tools_bin)
    runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"])
    short = runner.invoke(app, ["scan", "mozilla", "-c", str(cfg), "-p", "x", "-l", "other"])
    assert short.exit_code == 3
    bad = runner.invoke(
        app, ["scan", "-c", str(cfg), "-p", "a valid purpose here", "-l", "other", "--", "-rf"]
    )
    assert bad.exit_code == 1


def test_tools_command_reports_health(tmp_path: Path, tools_bin: Path) -> None:
    fake_sherlock(tools_bin)
    cfg = _config(tmp_path, tools_bin)
    result = runner.invoke(app, ["tools", "-c", str(cfg)])
    assert result.exit_code == 0
    lines = {line.split()[0]: line for line in result.stdout.splitlines()}
    assert "healthy" in lines["sherlock"] and "0.16.2" in lines["sherlock"]
    assert "unavailable" in lines["maigret"]


def test_worker_command_runs_queued_scans(tmp_path: Path, tools_bin: Path) -> None:
    from lynxgaze.classify import normalize
    from lynxgaze.context import AppContext
    from lynxgaze.domain import LegalBasis, ScanStatus, SeedType
    from lynxgaze.engine.orchestrator import Orchestrator, ScanRequest
    from lynxgaze.storage.models import Scan

    fake_sherlock(tools_bin)
    fake_maigret(tools_bin)
    cfg = _config(tmp_path, tools_bin)
    assert runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"]).exit_code == 0
    ctx = AppContext.from_config(cfg)
    try:
        submitted = Orchestrator(ctx).submit(
            ScanRequest(
                normalize("mozilla", SeedType.USERNAME), "queued from the web", LegalBasis.OTHER
            )
        )
    finally:
        ctx.close()
    result = runner.invoke(app, ["worker", "-c", str(cfg), "--once"])
    assert result.exit_code == 0, result.output
    ctx = AppContext.from_config(cfg)
    try:
        with ctx.db.session() as session:
            scan = session.get(Scan, submitted.scan_id)
            assert scan is not None and scan.status == ScanStatus.COMPLETED
    finally:
        ctx.close()


def test_scan_pivot_runs_in_scope_follow_ups(tmp_path: Path, tools_bin: Path) -> None:
    from ..fakes import fake_theharvester

    fake_theharvester(tools_bin)
    cfg = tmp_path / "lynxgaze.yaml"
    cfg.write_text(
        f"operator: tester\ndata_dir: {tmp_path / 'data'}\n"
        f"sandbox:\n  tools_bin_dirs: [{tools_bin}]\n"
        f"adapters:\n  theHarvester:\n    binary: {tools_bin / 'theHarvester'}\n"
        "pivot:\n  max_children: 2\n"
        "scope:\n  scopes:\n    - name: client\n      authorization_ref: SOW-7\n"
        "      domains: [example.com]\n"
    )
    assert runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"]).exit_code == 0
    base = ["scan", "-c", str(cfg), "-p", "attack surface review", "-l", "authorized_engagement"]
    result = runner.invoke(
        app, [*base, "example.com", "--tool", "theHarvester", "--pivot", "-f", "json"]
    )
    assert result.exit_code == 0, result.output
    assert "follow-up scans (2" in result.stdout
    assert "over the limit of 2 follow-up scans" in result.stdout
    refused = runner.invoke(app, [*base, "mozilla", "--type", "username", "--pivot"])
    assert refused.exit_code != 0
    assert "domain and IP seeds only" in refused.output


def test_tool_output_cannot_inject_terminal_escapes(tmp_path: Path, tools_bin: Path) -> None:
    from ..fakes import write_script

    write_script(
        tools_bin / "sherlock",
        """
        import sys
        if sys.argv[1:] == ["--version"]:
            print("Sherlock v0.16.2"); sys.exit(0)
        # A hostile site's answer echoed by the tool: set the clipboard, clear the screen.
        sys.stderr.write("boom \\x1b]52;c;ZXZpbA==\\x07\\x1b[2J\\u202eevil\\n"); sys.exit(1)
        """,
    )
    fake_maigret(tools_bin)
    cfg = _config(tmp_path, tools_bin)
    runner.invoke(app, ["init", "-c", str(cfg), "--accept-terms"])
    result = runner.invoke(
        app, ["scan", "mozilla", "-c", str(cfg), "-p", "terminal safety check", "-l", "other"]
    )
    assert "boom" in result.stdout
    assert "\x1b" not in result.stdout and "‮" not in result.stdout
    assert "\\x1b]52" in result.stdout  # shown, harmlessly


def test_data_directory_is_private(tmp_path: Path) -> None:
    from lynxgaze.config import load_settings
    from lynxgaze.context import AppContext

    ctx = AppContext.create(load_settings(data_dir=tmp_path / "fresh", operator="t"))
    ctx.close()
    assert (tmp_path / "fresh").stat().st_mode & 0o777 == 0o700
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    shared.chmod(0o755)
    cfg = tmp_path / "lynxgaze.yaml"
    cfg.write_text(f"operator: t\ndata_dir: {shared}\n")
    doctor = runner.invoke(app, ["doctor", "-c", str(cfg), "--json"])
    checks = {c["name"]: c for c in json.loads(doctor.stdout)}
    assert checks["data directory"]["status"] == "WARN"
    assert "chmod 700" in checks["data directory"]["detail"]
