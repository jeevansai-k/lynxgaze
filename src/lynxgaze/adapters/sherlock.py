"""Sherlock adapter (https://github.com/sherlock-project/sherlock, MIT).

Runs ``sherlock`` as a separate process and parses the CSV report it writes:
columns ``username, name, url_main, url_user, exists, http_status,
response_time_s``. ``exists`` is one of Claimed / Available / Unknown / Illegal /
WAF (sherlock_project/result.py, v0.16.2).

Flags used and why:
* ``--csv --print-all``: write every site, so "Available" can contradict another
  tool's positive result.
* ``--local``: use the site list shipped with the pinned version (reproducible).
  Sherlock's online exclusion list is therefore not applied; all results are
  treated as unverified leads anyway.
* ``--`` before the username: a username can never be read as an option.
"""

from __future__ import annotations

import csv
import io
from typing import Any, ClassVar

from lynxgaze.adapters.base import RunContext, SubprocessAdapter, redact_command
from lynxgaze.classify import ensure_argv_safe
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    Polarity,
    RunStatus,
    Seed,
    SeedType,
)
from lynxgaze.engine.normalize import account_display, account_key, platform_of
from lynxgaze.guardrails.sensitive import SensitivePolicy

# Base reliability of a "Claimed" result (a judgment call; see docs/scoring.md).
CLAIMED_CONFIDENCE = 0.45
_POLARITY = {
    "Claimed": Polarity.POSITIVE,
    "Available": Polarity.NEGATIVE,
    "Unknown": Polarity.INCONCLUSIVE,
    "Illegal": Polarity.INCONCLUSIVE,
    "WAF": Polarity.INCONCLUSIVE,
}
EXPECTED_COLUMNS = ("username", "name", "url_main", "url_user", "exists")
# Sherlock reports "Available" for some sites when the request was blocked (seen in
# recorded data: GitHub answered 403 and Sherlock said "Available"). A blocked
# request proves nothing, so such rows are inconclusive, not negative.
_BLOCKING_HTTP_STATUSES = {401, 403, 407, 429}


def _looks_blocked(http_status: str | None) -> bool:
    try:
        code = int(http_status or "")
    except ValueError:
        return False
    return code in _BLOCKING_HTTP_STATUSES or code >= 500


class SherlockAdapter(SubprocessAdapter):
    name: ClassVar[str] = "sherlock"
    description: ClassVar[str] = "Username presence across social networks (Sherlock)"
    seed_types = frozenset({SeedType.USERNAME})
    methodology: ClassVar[str] = "username-probe"
    binary_name: ClassVar[str] = "sherlock"
    pinned_version: ClassVar[str | None] = "0.16.2"

    def build_argv(self, binary: str, username: str, outdir: str) -> list[str]:
        opts = self.options
        argv = [binary, "--csv", "--print-all", "--no-color"]
        if opts.get("use_local_data", True):
            argv.append("--local")
        argv += ["--timeout", str(int(opts.get("site_timeout", 20)))]
        for site in opts.get("sites", []):
            argv += ["--site", ensure_argv_safe(str(site))]
        argv += ["--folderoutput", outdir, "--", ensure_argv_safe(username)]
        return argv

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        binary = self.binary()
        if binary is None:
            return self.failed(None, f"{self.binary_name!r} not installed", ctx, RunStatus.SKIPPED)
        outdir = ctx.workdir / "out"
        argv = self.build_argv(binary, seed.value, str(outdir))
        proc = await ctx.sandbox.run(argv, workdir=ctx.workdir, timeout=ctx.timeout)
        ctx.store_process_output(proc)

        report = outdir / f"{seed.value}.csv"
        if not report.is_file():
            reason = "timed out" if proc.timed_out else f"no CSV report (exit {proc.exit_code})"
            # A run that ended without a report (network error, crash at start-up)
            # may succeed on a retry; a timeout or a malformed report will not.
            return self.failed(
                proc, f"{reason}: {proc.stderr_tail()}", ctx, retryable=not proc.timed_out
            )

        text = report.read_bytes().decode("utf-8", errors="replace")
        try:
            # Remove rows about withheld (sensitive) platforms before anything is stored.
            text, withheld = filter_csv(text, ctx.policy)
            artifact = ctx.store(text.encode("utf-8"), "report.csv", "text/csv")
            findings, stats = parse_csv(text, artifact.sha256, ctx.policy)
        except ValueError as exc:
            return self.failed(proc, f"unexpected CSV format: {exc}", ctx, RunStatus.FAILED)
        if withheld:
            stats["withheld_sensitive"] = withheld

        status = RunStatus.OK if proc.ok else RunStatus.PARTIAL
        error = None
        if status is RunStatus.PARTIAL:
            why = "timed out" if proc.timed_out else f"exit code {proc.exit_code}"
            error = f"report written but tool {why}: {proc.stderr_tail(500)}"
        elif mostly_inconclusive(stats):
            # Sherlock exits 0 even when it could not reach the sites (proxy down,
            # network blocked); without this the scan would look complete.
            status = RunStatus.PARTIAL
            error = (
                f"{inconclusive_count(stats)} of {stats['rows']} site checks were inconclusive "
                "(connection errors or blocking); results are incomplete. Check the network "
                "or proxy settings."
            )
        return AdapterResult(
            status=status,
            findings=findings,
            artifacts=list(ctx.stored),
            error=error,
            command=redact_command(argv),
            exit_code=proc.exit_code,
            stats=stats,
        )


#: A run where at least this share of checks is inconclusive did not really work.
MOSTLY_INCONCLUSIVE_RATIO = 0.8
_MIN_ROWS_FOR_RATIO = 20


def inconclusive_count(stats: dict[str, int]) -> int:
    keys = ("status_unknown", "status_waf", "status_illegal", "blocked_suspected")
    return sum(stats.get(k, 0) for k in keys)


def mostly_inconclusive(stats: dict[str, int]) -> bool:
    rows = stats.get("rows", 0)
    return (
        rows >= _MIN_ROWS_FOR_RATIO
        and inconclusive_count(stats) / rows >= MOSTLY_INCONCLUSIVE_RATIO
    )


def _row_platform(row: dict[str, str]) -> str:
    return platform_of((row.get("url_main") or "").strip() or (row.get("url_user") or "").strip())


def _reader(text: str) -> csv.DictReader[str]:
    reader = csv.DictReader(io.StringIO(text))
    header = tuple(reader.fieldnames or ())
    missing = [c for c in EXPECTED_COLUMNS if c not in header]
    if missing:
        raise ValueError(f"missing columns {missing}; got {list(header)}")
    return reader


def filter_csv(text: str, policy: SensitivePolicy) -> tuple[str, int]:
    """Drop rows about withheld platforms. Returns (csv text, rows dropped)."""
    reader = _reader(text)
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(reader.fieldnames or []), lineterminator="\n")
    writer.writeheader()
    dropped = 0
    for row in reader:
        if policy.withholds(_row_platform(row)):
            dropped += 1
        else:
            writer.writerow(row)
    return (out.getvalue() if dropped else text), dropped


def parse_csv(
    text: str, artifact_sha256: str | None = None, policy: SensitivePolicy | None = None
) -> tuple[list[Finding], dict[str, int]]:
    """Parse a Sherlock CSV report into findings. Raises ValueError on format drift."""
    policy = policy or SensitivePolicy()
    reader = _reader(text)

    findings: list[Finding] = []
    stats: dict[str, int] = {"rows": 0}
    for row_number, row in enumerate(reader, start=2):  # header is line 1
        stats["rows"] += 1
        state = (row.get("exists") or "").strip()
        status_key = f"status_{state.lower() or 'blank'}"
        stats[status_key] = stats.get(status_key, 0) + 1
        polarity = _POLARITY.get(state, Polarity.INCONCLUSIVE)
        blocked = polarity is Polarity.NEGATIVE and _looks_blocked(row.get("http_status"))
        if blocked:
            polarity = Polarity.INCONCLUSIVE
            stats["blocked_suspected"] = stats.get("blocked_suspected", 0) + 1
        username = (row.get("username") or "").strip()
        url_user = (row.get("url_user") or "").strip()
        platform = _row_platform(row)
        if policy.withholds(platform):  # defence in depth; filter_csv runs first
            stats["withheld_sensitive"] = stats.get("withheld_sensitive", 0) + 1
            continue
        if not username or not platform:
            stats["skipped_rows"] = stats.get("skipped_rows", 0) + 1
            continue
        attributes: dict[str, Any] = {
            "site": row.get("name"),
            "platform": platform,
            "url": url_user,
            "tool_status": state,
        }
        if blocked:
            attributes["blocked_suspected"] = True
        if row.get("http_status"):
            attributes["http_status"] = row["http_status"]
        if row.get("response_time_s"):
            attributes["response_time_s"] = row["response_time_s"]
        findings.append(
            Finding(
                adapter=SherlockAdapter.name,
                kind=FindingKind.ACCOUNT_PRESENCE,
                polarity=polarity,
                entity_type=EntityType.ACCOUNT,
                entity_key=account_key(platform, username),
                entity_display=account_display(platform, username),
                confidence=CLAIMED_CONFIDENCE if polarity is Polarity.POSITIVE else 0.0,
                attributes=attributes,
                artifact_sha256=artifact_sha256,
                artifact_locator=f"csv:line={row_number}",
            )
        )
    return findings, stats
