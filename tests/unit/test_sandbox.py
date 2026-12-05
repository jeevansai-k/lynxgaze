from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

import pytest

from lynxgaze.config import SandboxSettings
from lynxgaze.sandbox import Sandbox


@pytest.fixture
def sandbox(tmp_path: Path) -> Sandbox:
    return Sandbox(
        SandboxSettings(kill_grace_seconds=0.5, max_output_mb=1, tools_bin_dirs=[tmp_path / "bin"])
    )


async def test_runs_argv_without_a_shell(sandbox: Sandbox, tmp_path: Path) -> None:
    result = await sandbox.run(
        ["/bin/echo", "$(whoami)", ";", "rm", "-rf", "/"], workdir=tmp_path, timeout=10
    )
    assert result.ok
    assert result.stdout.decode().strip() == "$(whoami) ; rm -rf /"


async def test_environment_is_cleared(
    sandbox: Sandbox, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LYNX_SECRET_SHODAN_API_KEY", "should-not-leak")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "nope")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    result = await sandbox.run(["/usr/bin/env"], workdir=tmp_path, timeout=10)
    env = dict(line.split("=", 1) for line in result.stdout.decode().splitlines() if "=" in line)
    assert "LYNX_SECRET_SHODAN_API_KEY" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert env["HTTPS_PROXY"] == "http://proxy.example:3128"
    assert env["HOME"] == str(tmp_path / "home")
    assert env["TMPDIR"] == str(tmp_path / "tmp")


async def test_timeout_kills_the_whole_process_group(sandbox: Sandbox, tmp_path: Path) -> None:
    pidfile = tmp_path / "child.pid"
    script = f"sleep 300 & echo $! > {pidfile}; wait"
    start = time.monotonic()
    result = await sandbox.run(["/bin/sh", "-c", script], workdir=tmp_path, timeout=1)
    assert result.timed_out
    assert not result.ok
    assert time.monotonic() - start < 10
    child = int(pidfile.read_text())
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        await asyncio.sleep(0.05)
    else:
        pytest.fail("grandchild process survived the timeout")


async def test_output_cap_stops_runaway_tools(sandbox: Sandbox, tmp_path: Path) -> None:
    result = await sandbox.run(["/usr/bin/yes"], workdir=tmp_path, timeout=20)
    assert result.output_truncated
    assert not result.ok
    assert len(result.stdout) + len(result.stderr) <= 1024 * 1024


async def test_resource_limits_applied_when_prlimit_exists(
    sandbox: Sandbox, tmp_path: Path
) -> None:
    if sandbox._prlimit is None:
        pytest.skip("prlimit not installed")
    result = await sandbox.run(["/bin/sh", "-c", "ulimit -n"], workdir=tmp_path, timeout=10)
    assert result.limits_applied
    assert result.stdout.decode().strip() == str(SandboxSettings().max_open_files)


def test_resolve_binary_prefers_tool_dirs(sandbox: Sandbox, tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    tool = bin_dir / "mytool"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    assert sandbox.resolve_binary("mytool") == str(tool)
    assert sandbox.resolve_binary("definitely-not-a-tool-xyz") is None


async def test_leftover_background_processes_are_stopped(sandbox: Sandbox, tmp_path: Path) -> None:
    """A tool that exits but leaves a child holding stdout (like Amass's engine)."""
    pidfile = tmp_path / "engine.pid"
    script = f"sleep 300 & echo $! > {pidfile}; echo done"
    start = time.monotonic()
    result = await sandbox.run(["/bin/sh", "-c", script], workdir=tmp_path, timeout=60)
    assert result.ok and not result.timed_out
    assert b"done" in result.stdout
    assert time.monotonic() - start < 15
    child = int(pidfile.read_text())
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        await asyncio.sleep(0.05)
    else:
        pytest.fail("background child outlived the tool run")


async def test_daemons_that_leave_the_session_are_stopped(sandbox: Sandbox, tmp_path: Path) -> None:
    """Amass's engine moves to its own process group; the run marker still finds it."""
    pidfile = tmp_path / "daemon.pid"
    script = f"setsid sleep 300 > /dev/null 2>&1 < /dev/null & echo $! > {pidfile}; sleep 0.5"
    result = await sandbox.run(["/bin/sh", "-c", script], workdir=tmp_path, timeout=60)
    assert result.ok
    daemon = int(pidfile.read_text())
    for _ in range(50):
        if not _alive_or_zombie(daemon):
            break
        await asyncio.sleep(0.1)
    else:
        pytest.fail("daemon outlived the tool run")


def _alive_or_zombie(pid: int) -> bool:
    try:
        status = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return False
    return "State:\tZ" not in status
