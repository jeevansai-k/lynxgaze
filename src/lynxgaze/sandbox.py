"""Run external tools as isolated child processes.

Every tool invocation goes through :meth:`Sandbox.run`, which:

* executes an argv list directly (never a shell), so seeds cannot inject commands;
* starts the tool in its own session/process group, so a timeout kills the tool
  and every child it spawned;
* clears the environment and sets a private HOME and TMPDIR under the run's
  working directory, copying only explicitly allowed variables (e.g. proxies);
* applies resource limits through ``prlimit`` when it is installed (address
  space, open files, no core dumps);
* caps captured stdout/stderr and kills the tool if the cap is exceeded;
* enforces a wall-clock timeout: SIGTERM, a grace period, then SIGKILL;
* after the tool exits, stops anything it left running: first its process
  group, then every process that still carries this run's marker variable in
  its environment. The marker catches daemons that leave the process group or
  session (Amass's collection engine does both).

Container-level isolation (non-root user, no capabilities, read-only root) is
added by the Docker setup; this module does not rely on it.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import signal
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lynxgaze.config import SandboxSettings
from lynxgaze.log import get_logger, redact_text

log = get_logger(__name__)
_READ_CHUNK = 64 * 1024
#: How long to wait for output pipes to close after the tool itself has exited.
_DRAIN_GRACE_SECONDS = 2.0
#: Environment variable set to a unique id for every run, to find its processes.
RUN_MARKER_VAR = "LYNX_SANDBOX_RUN"


def _marked_pids(marker: bytes) -> list[int]:
    """PIDs whose environment contains ``marker`` (Linux /proc; own processes only)."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    me = os.getpid()
    found = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit() or int(entry.name) == me:
            continue
        try:
            environ = (entry / "environ").read_bytes()
        except OSError:
            continue
        if marker in environ.split(b"\0"):
            found.append(int(entry.name))
    return found


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


_SYSTEM_PATH = ("/usr/local/bin", "/usr/bin", "/bin")


@dataclass(frozen=True)
class ProcessResult:
    argv: list[str]
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    duration: float
    timed_out: bool = False
    output_truncated: bool = False
    limits_applied: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.output_truncated

    def stderr_tail(self, max_chars: int = 2000) -> str:
        text = self.stderr.decode("utf-8", errors="replace").strip()
        return redact_text(text[-max_chars:])


class Sandbox:
    def __init__(self, settings: SandboxSettings) -> None:
        self.settings = settings
        self._prlimit = shutil.which("prlimit")

    @property
    def search_path(self) -> str:
        dirs = [str(d) for d in self.settings.tools_bin_dirs]
        return os.pathsep.join([*dirs, *_SYSTEM_PATH])

    def resolve_binary(self, name: str) -> str | None:
        """Find a tool binary in the configured tool dirs, then the system PATH."""
        if os.sep in name:
            path = Path(name)
            return str(path) if path.is_file() and os.access(path, os.X_OK) else None
        found = shutil.which(name, path=self.search_path)
        return found or shutil.which(name)

    def build_env(self, workdir: Path, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        home = workdir / "home"
        tmp = workdir / "tmp"
        home.mkdir(parents=True, exist_ok=True)
        tmp.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": self.search_path,
            "HOME": str(home),
            "TMPDIR": str(tmp),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "NO_COLOR": "1",
            "TERM": "dumb",
        }
        for key in self.settings.passthrough_env:
            if key in os.environ:
                env[key] = os.environ[key]
        if extra:
            env.update(extra)
        return env

    def _limit_prefix(self) -> list[str]:
        if not self._prlimit:
            return []
        s = self.settings
        return [
            self._prlimit,
            f"--as={s.memory_mb * 1024 * 1024}",
            f"--nofile={s.max_open_files}",
            "--core=0",
            "--",
        ]

    async def run(
        self,
        argv: Sequence[str],
        *,
        workdir: Path,
        timeout: float,
        extra_env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        if not argv:
            raise ValueError("empty argv")
        args = [str(a) for a in argv]
        prefix = self._limit_prefix()
        if not prefix:
            log.warning("sandbox.no_prlimit", detail="resource limits not applied")
        env = self.build_env(workdir, extra_env)
        run_id = uuid.uuid4().hex
        env[RUN_MARKER_VAR] = run_id
        cap = self.settings.max_output_mb * 1024 * 1024
        start = time.monotonic()

        proc = await asyncio.create_subprocess_exec(
            *prefix,
            *args,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=workdir,
            env=env,
            start_new_session=True,
        )
        out = bytearray()
        err = bytearray()
        truncated = asyncio.Event()

        async def drain(stream: asyncio.StreamReader | None, buf: bytearray) -> None:
            if stream is None:
                return
            while chunk := await stream.read(_READ_CHUNK):
                room = cap - len(out) - len(err)
                if room <= 0:
                    truncated.set()
                    return
                buf.extend(chunk[:room])

        async def watch_cap() -> None:
            await truncated.wait()
            await self._terminate(proc)

        watcher = asyncio.create_task(watch_cap())
        drains = asyncio.gather(drain(proc.stdout, out), drain(proc.stderr, err))
        timed_out = exited = False
        try:
            # Not proc.wait(): since Python 3.14 it only returns once every pipe
            # is closed, so a leftover child holding stdout would block it.
            await asyncio.wait_for(self._wait_exit(proc), timeout=timeout)
            exited = True
        except TimeoutError:
            timed_out = True
        finally:
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher
            if not exited:
                await self._terminate(proc)
            # The tool has exited. Anything it left running (e.g. a background
            # engine that still holds stdout) is stopped, so no tool process
            # outlives its run and the output pipes close.
            await self._reap_group(proc.pid, drains)
            await self._reap_marked(run_id)
            await self._close(proc, drains)

        result = ProcessResult(
            argv=args,
            exit_code=proc.returncode,
            stdout=bytes(out),
            stderr=bytes(err),
            duration=time.monotonic() - start,
            timed_out=timed_out,
            output_truncated=truncated.is_set(),
            limits_applied=bool(prefix),
        )
        log.debug(
            "sandbox.finished",
            tool=args[0],
            exit_code=result.exit_code,
            timed_out=timed_out,
            truncated=result.output_truncated,
            duration=round(result.duration, 2),
        )
        return result

    async def _reap_group(self, pgid: int, drains: asyncio.Future[Any]) -> None:
        """Give output a moment to finish, then stop every remaining group member."""
        try:
            await asyncio.wait_for(asyncio.shield(drains), timeout=_DRAIN_GRACE_SECONDS)
            return
        except TimeoutError:
            pass
        self._signal_group(pgid, signal.SIGTERM)
        try:
            await asyncio.wait_for(asyncio.shield(drains), timeout=self.settings.kill_grace_seconds)
            return
        except TimeoutError:
            pass
        self._signal_group(pgid, signal.SIGKILL)

    async def _close(self, proc: asyncio.subprocess.Process, drains: asyncio.Future[Any]) -> None:
        """Finish reading output and collect the exit status, without hanging."""
        try:
            await asyncio.wait_for(asyncio.shield(drains), timeout=_DRAIN_GRACE_SECONDS)
        except TimeoutError:
            log.warning("sandbox.output_not_closed", pid=proc.pid)
            drains.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await drains
        # Normally immediate now that the pipes are closed; never block on it.
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(proc.wait(), timeout=_DRAIN_GRACE_SECONDS)

    @staticmethod
    async def _wait_exit(proc: asyncio.subprocess.Process) -> None:
        """Return when the tool process has exited, whatever its pipes are doing."""
        if proc.returncode is not None:
            return
        try:
            pidfd = os.pidfd_open(proc.pid)
        except ProcessLookupError:
            return  # already exited and reaped
        except (OSError, AttributeError):
            await proc.wait()  # no pidfd support: best effort
            return
        loop = asyncio.get_running_loop()
        exited = asyncio.Event()
        loop.add_reader(pidfd, exited.set)
        try:
            await exited.wait()
        finally:
            loop.remove_reader(pidfd)
            os.close(pidfd)

    async def _reap_marked(self, run_id: str) -> None:
        """Stop processes from this run that escaped its process group or session."""
        marker = f"{RUN_MARKER_VAR}={run_id}".encode()
        pids = _marked_pids(marker)
        if not pids:
            return
        log.info("sandbox.reaping", count=len(pids))
        for pid in pids:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGTERM)
        for _ in range(max(1, int(self.settings.kill_grace_seconds * 10))):
            if not any(_alive(p) for p in pids):
                break
            await asyncio.sleep(0.1)
        for pid in pids:
            if _alive(pid):
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.kill(pid, signal.SIGKILL)

    async def _terminate(self, proc: asyncio.subprocess.Process) -> None:
        """SIGTERM the whole process group, then SIGKILL after the grace period."""
        if proc.returncode is not None:
            return
        self._signal_group(proc.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(self._wait_exit(proc), timeout=self.settings.kill_grace_seconds)
        except TimeoutError:
            self._signal_group(proc.pid, signal.SIGKILL)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wait_exit(proc), timeout=_DRAIN_GRACE_SECONDS)
        # Children that ignored SIGTERM and outlived the leader.
        self._signal_group(proc.pid, signal.SIGKILL)

    @staticmethod
    def _signal_group(pid: int, sig: signal.Signals) -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pid, sig)
