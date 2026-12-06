"""Test doubles: fake tool binaries and in-process fake adapters."""

from __future__ import annotations

import asyncio
import stat
import textwrap
from pathlib import Path
from typing import ClassVar

from lynxgaze.adapters.base import Adapter, RunContext
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    HealthReport,
    HealthState,
    Polarity,
    RunStatus,
    Seed,
    SeedType,
)

FIXTURES = Path(__file__).parent / "fixtures"
SHERLOCK_CSV = FIXTURES / "sherlock" / "mozilla-0.16.2.csv"
MAIGRET_JSON = FIXTURES / "maigret" / "report_mozilla_simple-0.6.7.json"


def write_script(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env python3\n" + textwrap.dedent(body))
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def fake_sherlock(bin_dir: Path, mode: str = "ok") -> Path:
    """A `sherlock` that answers --version and writes the recorded CSV."""
    return write_script(
        bin_dir / "sherlock",
        f"""
        import shutil, sys, time
        args = sys.argv[1:]
        if args == ["--version"]:
            print("Sherlock v0.16.2"); sys.exit(0)
        mode = {mode!r}
        if mode.startswith("flaky:"):
            import pathlib
            counter = pathlib.Path(mode[6:])
            n = int(counter.read_text()) if counter.exists() else 0
            counter.write_text(str(n + 1))
            if n == 0:
                print("ConnectionError: temporary failure", file=sys.stderr); sys.exit(1)
        if mode == "crash":
            print("Traceback: boom", file=sys.stderr); sys.exit(1)
        if mode == "hang":
            time.sleep(60)
        out = args[args.index("--folderoutput") + 1]
        user = args[args.index("--") + 1]
        import os; os.makedirs(out, exist_ok=True)
        if mode == "offline":  # every check failed, e.g. proxy unreachable; exit code 0
            rows = ["username,name,url_main,url_user,exists,http_status,response_time_s"]
            def row(i):
                site = f"https://s{{i}}.example.com/"
                return f"{{user}},S{{i}},{{site}},{{site}}{{user}},Unknown,,"
            rows += [row(i) for i in range(40)]
            open(f"{{out}}/{{user}}.csv", "w").write("\\n".join(rows) + "\\n"); sys.exit(0)
        if mode == "drift":
            open(f"{{out}}/{{user}}.csv", "w").write("site,found\\nGitHub,yes\\n"); sys.exit(0)
        shutil.copy({str(SHERLOCK_CSV)!r}, f"{{out}}/{{user}}.csv")
        print("[*] done")
        """,
    )


def fake_maigret(bin_dir: Path, mode: str = "ok") -> Path:
    return write_script(
        bin_dir / "maigret",
        f"""
        import os, shutil, sys, time
        args = sys.argv[1:]
        if args == ["--version"]:
            print("maigret 0.6.7"); sys.exit(0)
        for banned in ("--cloudflare-bypass", "--permute", "--ai", "--use-disabled-sites"):
            if banned in args:
                print("banned flag " + banned, file=sys.stderr); sys.exit(9)
        if {mode!r} == "hang":
            time.sleep(60)
        out = args[args.index("--folderoutput") + 1]
        user = args[args.index("--") + 1]
        os.makedirs(out, exist_ok=True)
        shutil.copy({str(MAIGRET_JSON)!r}, f"{{out}}/report_{{user}}_simple.json")
        """,
    )


def account_finding(
    adapter: str,
    platform: str,
    user: str,
    polarity: Polarity = Polarity.POSITIVE,
    confidence: float = 0.5,
) -> Finding:
    return Finding(
        adapter=adapter,
        kind=FindingKind.ACCOUNT_PRESENCE,
        polarity=polarity,
        entity_type=EntityType.ACCOUNT,
        entity_key=f"{platform}/{user.casefold()}",
        entity_display=f"{user} @ {platform}",
        confidence=confidence if polarity is Polarity.POSITIVE else 0.0,
    )


class FakeAdapter(Adapter):
    """In-process adapter whose behaviour is chosen per test.

    Behaviours: ok, crash (raises), hang, unavailable, fail (non-retryable
    failure), flaky:N (retryable failure on the first N calls, then ok).
    """

    name: ClassVar[str] = "fake"
    seed_types = frozenset({SeedType.USERNAME})
    methodology: ClassVar[str] = "fake-method"

    def __init__(
        self,
        name: str,
        behaviour: str = "ok",
        findings: list[Finding] | None = None,
        methodology: str = "fake-method",
        delay: float = 0.0,
        **settings: object,
    ) -> None:
        from lynxgaze.config import AdapterSettings, SandboxSettings
        from lynxgaze.sandbox import Sandbox

        merged = {"timeout_seconds": 1, "retries": 0, **settings}
        super().__init__(AdapterSettings(**merged), Sandbox(SandboxSettings()))  # type: ignore[arg-type]
        self.name = name  # type: ignore[misc]
        self.methodology = methodology  # type: ignore[misc]
        self.behaviour = behaviour
        self.findings = findings or []
        self.delay = delay
        self.calls = 0
        self.running = 0
        self.max_running = 0

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        self.calls += 1
        self.running += 1
        self.max_running = max(self.max_running, self.running)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            if self.behaviour == "crash":
                raise RuntimeError("adapter bug")
            if self.behaviour == "hang":
                await asyncio.sleep(3600)
            ctx.store(f"raw output {self.name} {seed.value}".encode(), "stdout")
            if self.behaviour == "fail":
                return AdapterResult(
                    status=RunStatus.FAILED, error="bad output", artifacts=list(ctx.stored)
                )
            if self.behaviour.startswith("flaky:") and self.calls <= int(self.behaviour[6:]):
                return AdapterResult(
                    status=RunStatus.FAILED,
                    error=f"network error {self.calls}",
                    artifacts=list(ctx.stored),
                    retryable=True,
                )
            return AdapterResult(
                status=RunStatus.OK, findings=self.findings, artifacts=list(ctx.stored)
            )
        finally:
            self.running -= 1

    async def health(self) -> HealthReport:
        if self.behaviour == "unavailable":
            return HealthReport(
                adapter=self.name, state=HealthState.UNAVAILABLE, detail="not installed"
            )
        return HealthReport(adapter=self.name, state=HealthState.HEALTHY, tool_version="1.0")


HOLEHE_STDOUT = FIXTURES / "holehe" / "test-example-com-14da70f.txt"
WMN_EXCERPT = FIXTURES / "whatsmyname" / "wmn-excerpt.json"


def fake_holehe(bin_dir: Path, mode: str = "ok") -> Path:
    """A `holehe` that prints its --help banner and replays recorded output."""
    return write_script(
        bin_dir / "holehe",
        f"""
        import subprocess, sys
        args = sys.argv[1:]
        if args == ["--help"]:
            print("usage: holehe [-h] EMAIL"); print(); print("holehe v1.61"); sys.exit(0)
        mode = {mode!r}
        unsafe = "-C" in args or "--csv" in args
        if unsafe or "--no-password-recovery" not in args:
            print("unsafe flags", file=sys.stderr); sys.exit(9)
        if mode == "selfupdate":
            # What Holehe does when PyPI has a newer release.
            code = subprocess.call(["pip3", "install", "--upgrade", "holehe"])
            print("Holehe has just been updated, you can restart it.")
            print(f"pip-exit={{code}}", file=sys.stderr)
            sys.exit(0)
        if mode == "crash":
            print("Traceback: httpx.ConnectError", file=sys.stderr); sys.exit(1)
        print(open({str(HOLEHE_STDOUT)!r}).read(), end="")
        """,
    )


AMASS_DB = FIXTURES / "amass" / "owasp-org-5.1.3.db"
HARVEST_JSONL = FIXTURES / "theharvester" / "example-com-5.0.0.jsonl"


def fake_amass(bin_dir: Path, mode: str = "ok") -> Path:
    """An `amass` that, like the real one, leaves a background engine running."""
    return write_script(
        bin_dir / "amass",
        f"""
        import os, shutil, subprocess, sys
        args = sys.argv[1:]
        if args == ["-version"]:
            print("v5.1.3"); sys.exit(0)
        for banned in ("-active", "-brute", "-alts"):
            if banned in args:
                print("banned flag " + banned, file=sys.stderr); sys.exit(9)
        if "-rigid" not in args:
            print("missing -rigid", file=sys.stderr); sys.exit(9)
        if {mode!r} == "crash":
            print("engine failed to start", file=sys.stderr); sys.exit(1)
        conf = os.path.join(os.environ["HOME"], ".config", "amass")
        os.makedirs(conf, exist_ok=True)
        shutil.copy({str(AMASS_DB)!r}, os.path.join(conf, "asset.db"))
        log = os.path.join(conf, "session-test.log")
        open(log, "w").write('{{"msg":"relationship discovered"}}\\n')
        # The real enum starts an engine that keeps running and holds stdout.
        subprocess.Popen(["sleep", "300"])
        print("done")
        """,
    )


def fake_theharvester(bin_dir: Path, mode: str = "ok") -> Path:
    return write_script(
        bin_dir / "theHarvester",
        f"""
        import os, shutil, sys
        args = sys.argv[1:]
        if args == ["-h"]:
            print("* theHarvester 5.0.0 *"); sys.exit(0)
        active = ("-c", "--dns-brute", "-t", "--take-over", "--screenshot", "-a", "--api-scan",
                  "--vhost", "-n", "--dns-lookup", "-r", "--dns-resolve", "-s", "--shodan")
        for banned in active:
            if banned in args:
                print("active flag " + banned, file=sys.stderr); sys.exit(9)
        if "-p" in args:
            path = os.path.join(os.environ["HOME"], ".theHarvester", "proxies.yaml")
            print("proxy config: " + open(path).read().replace(chr(10), " "), file=sys.stderr)
        prefix = args[args.index("-f") + 1]
        if {mode!r} == "crash":
            sys.exit(1)
        shutil.copy({str(HARVEST_JSONL)!r}, prefix + ".jsonl")
        """,
    )


XSS = "<script>alert(1)</script>"


def hostile_findings() -> list[Finding]:
    """Findings whose text tries to inject HTML and JavaScript into a page."""

    def url(key: str, display: str) -> Finding:
        return Finding(
            adapter="fake",
            kind=FindingKind.ASSET_DISCOVERED,
            polarity=Polarity.POSITIVE,
            entity_type=EntityType.URL,
            entity_key=key,
            entity_display=display,
            confidence=0.6,
            attributes={"bio": '<img src=x onerror="alert(3)">', "link": "javascript:alert(4)"},
        )

    hostile = account_finding("fake", "x.com", "mozilla")
    hostile = hostile.model_copy(update={"entity_display": XSS})
    return [
        hostile,
        url("javascript:alert(2)//", "click me"),
        url("https://example.com/<b>bold</b>", "https://example.com/<b>bold</b>"),
    ]


EXIFTOOL_JSON = FIXTURES / "exiftool" / "tagged-13.65.json"
TAGGED_JPEG = FIXTURES / "exiftool" / "tagged.jpg"


def fake_exiftool(bin_dir: Path, mode: str = "ok") -> Path:
    """An `exiftool` that answers -ver and replays recorded JSON for one file.

    Every call is appended to `calls.log` next to the script.
    """
    log = bin_dir / "exiftool-calls.log"
    return write_script(
        bin_dir / "exiftool",
        f"""
        import sys
        args = sys.argv[1:]
        open({str(log)!r}, "a").write(" ".join(args) + "\\n")
        if args == ["-ver"]:
            print("13.65"); sys.exit(0)
        assert args[:5] == ["-json", "-G1", "-a", "-n", "--"], args
        mode = {mode!r}
        if mode == "error":
            print('[{{"SourceFile": "x", "ExifTool:Error": "File format error"}}]'); sys.exit(1)
        if mode == "garbage":
            print("not json"); sys.exit(0)
        sys.stdout.write(open({str(EXIFTOOL_JSON)!r}).read())
        """,
    )
