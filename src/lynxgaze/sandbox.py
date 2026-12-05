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
* enforces a wall-clock timeout: SIGTERM, a grace period, then SIGKILL.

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
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from lynxgaze.config import SandboxSettings
from lynxgaze.log import get_logger, redact_text

log = get_logger(__name__)
_READ_CHUNK = 64 * 1024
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
        timed_out = False
        try:
            await asyncio.wait_for(
                asyncio.gather(drain(proc.stdout, out), drain(proc.stderr, err), proc.wait()),
                timeout=timeout,
            )
        except TimeoutError:
            timed_out = True
            await self._terminate(proc)
        finally:
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher
            if proc.returncode is None:
                await self._terminate(proc)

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

    async def _terminate(self, proc: asyncio.subprocess.Process) -> None:
        """SIGTERM the whole process group, then SIGKILL after the grace period."""
        if proc.returncode is not None:
            return
        self._signal_group(proc.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), timeout=self.settings.kill_grace_seconds)
        except TimeoutError:
            self._signal_group(proc.pid, signal.SIGKILL)
            await proc.wait()
        # Children that ignored SIGTERM and outlived the leader.
        self._signal_group(proc.pid, signal.SIGKILL)

    @staticmethod
    def _signal_group(pid: int, sig: signal.Signals) -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pid, sig)
