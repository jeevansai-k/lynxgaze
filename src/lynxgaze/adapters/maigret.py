"""Maigret adapter (https://github.com/soxoj/maigret, MIT).

Runs ``maigret`` as a separate process with ``--json simple`` and parses
``report_<username>_simple.json``: an object keyed by site name whose values
hold ``url_main``, ``url_user``, ``is_similar`` and ``status`` (with ``status``,
``ids`` and ``tags``). The simple report contains found accounts only.

Flags used and why:
* ``--no-recursion``: Maigret otherwise searches usernames it extracts from
  profiles. Lynx Gaze never follows leads from a person automatically.
* ``--no-autoupdate``: use the site database shipped with the pinned version.
* ``--exclude-tags``: sites tagged with special-category topics (adult, dating,
  health, religion) are never checked; see ``lynxgaze.guardrails.sensitive``.
* Never passed: ``--cloudflare-bypass``, ``--permute``, ``--ai``,
  ``--use-disabled-sites``.
* ``--`` before the username: a username can never be read as an option.

``is_similar`` marks sites whose check is a search ("similar usernames"), which is
weak evidence; such results get kind ``similar_account`` and do not count as
corroboration.
"""

from __future__ import annotations

import json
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
from lynxgaze.engine.normalize import (
    account_display,
    account_key,
    canonical_url,
    parse_list_literal,
    platform_of,
)
from lynxgaze.guardrails.sensitive import SENSITIVE_MAIGRET_TAGS, SensitivePolicy

# Base reliabilities (judgment calls; see docs/scoring.md).
CLAIMED_CONFIDENCE = 0.5
CLAIMED_WITH_PROFILE_CONFIDENCE = 0.7  # page parsed and profile fields extracted
SIMILAR_CONFIDENCE = 0.15
_MAX_FIELD_CHARS = 2000
_NAME_FIELDS = ("fullname", "name")
_LINK_FIELDS = ("links", "website")
_HASH_FIELDS = ("gravatar_email_md5_hash",)


class MaigretAdapter(SubprocessAdapter):
    name: ClassVar[str] = "maigret"
    description: ClassVar[str] = "Username presence and public profile fields (Maigret)"
    seed_types = frozenset({SeedType.USERNAME})
    methodology: ClassVar[str] = "username-probe"
    binary_name: ClassVar[str] = "maigret"
    pinned_version: ClassVar[str | None] = "0.6.7"

    def build_argv(self, binary: str, username: str, outdir: str) -> list[str]:
        opts = self.options
        site_args: list[str] = []
        for site in opts.get("sites", []):
            site_args += ["--site", ensure_argv_safe(str(site))]
        return [
            binary,
            "--json",
            "simple",
            "--folderoutput",
            outdir,
            "--no-recursion",
            "--no-autoupdate",
            "--no-progressbar",
            "--no-color",
            "--top-sites",
            str(int(opts.get("top_sites", 500))),
            "--timeout",
            str(int(opts.get("site_timeout", 20))),
            "--retries",
            str(int(opts.get("retries", 1))),
            "--max-connections",
            str(int(opts.get("max_connections", 50))),
            "--exclude-tags",
            ",".join(sorted(SENSITIVE_MAIGRET_TAGS)),
            *site_args,
            "--",
            ensure_argv_safe(username),
        ]

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        binary = self.binary()
        if binary is None:
            return self.failed(None, f"{self.binary_name!r} not installed", ctx, RunStatus.SKIPPED)
        outdir = ctx.workdir / "out"
        argv = self.build_argv(binary, seed.value, str(outdir))
        proc = await ctx.sandbox.run(argv, workdir=ctx.workdir, timeout=ctx.timeout)
        ctx.store_process_output(proc)

        report = outdir / f"report_{seed.value}_simple.json"
        if not report.is_file():
            reason = "timed out" if proc.timed_out else f"no JSON report (exit {proc.exit_code})"
            # A run that ended without a report (network error, crash at start-up)
            # may succeed on a retry; a timeout or a malformed report will not.
            return self.failed(
                proc, f"{reason}: {proc.stderr_tail()}", ctx, retryable=not proc.timed_out
            )

        data = report.read_bytes()
        try:
            raw = json.loads(data)
            # Remove withheld (sensitive) sites before anything is stored.
            kept, withheld = filter_report(raw, ctx.policy)
            if withheld:
                data = json.dumps(kept, indent=4, ensure_ascii=False).encode("utf-8")
            artifact = ctx.store(data, "report_simple.json", "application/json")
            findings, stats = parse_report(kept, artifact.sha256, ctx.policy)
        except (ValueError, TypeError, AttributeError) as exc:
            return self.failed(proc, f"unexpected JSON format: {exc}", ctx, RunStatus.FAILED)
        if withheld:
            stats["withheld_sensitive"] = withheld

        status = RunStatus.OK if proc.ok else RunStatus.PARTIAL
        error = None
        if status is RunStatus.PARTIAL:
            why = "timed out" if proc.timed_out else f"exit code {proc.exit_code}"
            error = f"report written but tool {why}: {proc.stderr_tail(500)}"
        return AdapterResult(
            status=status,
            findings=findings,
            artifacts=list(ctx.stored),
            error=error,
            command=redact_command(argv),
            exit_code=proc.exit_code,
            stats=stats,
        )


def _clip(value: Any) -> Any:
    if isinstance(value, str) and len(value) > _MAX_FIELD_CHARS:
        return value[:_MAX_FIELD_CHARS] + "…"
    return value


def _signals(ids: dict[str, Any], seed_username: str) -> dict[str, list[str]]:
    """Values the correlator may use to link accounts. Never used to start scans."""
    links: list[str] = []
    for key in _LINK_FIELDS:
        links += [canonical_url(u) for u in parse_list_literal(ids.get(key)) if "://" in u]
    names = [str(ids[k]).strip() for k in _NAME_FIELDS if str(ids.get(k) or "").strip()]
    hashes = [str(ids[k]).lower() for k in _HASH_FIELDS if ids.get(k)]
    handles = sorted(
        {
            str(v).strip()
            for k, v in ids.items()
            if "username" in k
            and isinstance(v, str)
            and v.strip()
            and v.strip().casefold() != seed_username.casefold()
        }
    )
    signals = {"links": sorted(set(links)), "names": names, "hashes": hashes, "handles": handles}
    return {k: v for k, v in signals.items() if v}


def _entry_platform(entry: dict[str, Any]) -> str:
    status = entry.get("status") if isinstance(entry.get("status"), dict) else {}
    url_main = str(entry.get("url_main") or "").strip()
    url_user = str(entry.get("url_user") or (status or {}).get("url") or "").strip()
    return platform_of(url_main or url_user)


def _entry_tags(entry: dict[str, Any]) -> set[str]:
    tags: set[str] = set()
    status = entry.get("status")
    if isinstance(status, dict):
        tags.update(str(t) for t in status.get("tags") or [])
    site = entry.get("site")
    if isinstance(site, dict):
        tags.update(str(t) for t in site.get("tags") or [])
    return tags


def is_withheld(entry: dict[str, Any], policy: SensitivePolicy) -> bool:
    return bool(_entry_tags(entry) & SENSITIVE_MAIGRET_TAGS) or policy.withholds(
        _entry_platform(entry)
    )


def filter_report(report: dict[str, Any], policy: SensitivePolicy) -> tuple[dict[str, Any], int]:
    """Drop sites that are withheld by the sensitive-data policy."""
    if not isinstance(report, dict):
        raise TypeError(f"expected an object at top level, got {type(report).__name__}")
    kept = {k: v for k, v in report.items() if not (isinstance(v, dict) and is_withheld(v, policy))}
    return kept, len(report) - len(kept)


def parse_report(
    report: dict[str, Any],
    artifact_sha256: str | None = None,
    policy: SensitivePolicy | None = None,
) -> tuple[list[Finding], dict[str, int]]:
    """Parse a Maigret ``simple`` JSON report. Raises on format drift."""
    if not isinstance(report, dict):
        raise TypeError(f"expected an object at top level, got {type(report).__name__}")
    policy = policy or SensitivePolicy()
    findings: list[Finding] = []
    stats = {"sites": 0, "claimed": 0, "similar": 0, "with_profile": 0, "skipped": 0}
    for site_name, entry in report.items():
        stats["sites"] += 1
        status = entry.get("status") or {}
        if not isinstance(status, dict):
            raise TypeError(f"site {site_name!r}: 'status' is not an object")
        if status.get("status") != "Claimed":
            stats["skipped"] += 1
            continue
        if is_withheld(entry, policy):  # defence in depth; filter_report runs first
            stats["withheld_sensitive"] = stats.get("withheld_sensitive", 0) + 1
            continue
        username = str(entry.get("username") or status.get("username") or "").strip()
        url_user = str(entry.get("url_user") or status.get("url") or "").strip()
        url_main = str(entry.get("url_main") or "").strip()
        platform = platform_of(url_main or url_user)
        if not username or not platform:
            stats["skipped"] += 1
            continue

        ids = status.get("ids") or {}
        if not isinstance(ids, dict):
            ids = {}
        similar = bool(entry.get("is_similar"))
        if similar:
            kind, confidence = FindingKind.SIMILAR_ACCOUNT, SIMILAR_CONFIDENCE
            stats["similar"] += 1
        elif ids:
            kind, confidence = FindingKind.ACCOUNT_PRESENCE, CLAIMED_WITH_PROFILE_CONFIDENCE
            stats["with_profile"] += 1
        else:
            kind, confidence = FindingKind.ACCOUNT_PRESENCE, CLAIMED_CONFIDENCE
        stats["claimed"] += 1

        attributes: dict[str, Any] = {
            "site": site_name,
            "platform": platform,
            "url": url_user,
            "tool_status": "Claimed",
            "tags": status.get("tags") or [],
        }
        if entry.get("http_status") is not None:
            attributes["http_status"] = entry["http_status"]
        if ids:
            attributes["profile"] = {str(k): _clip(v) for k, v in ids.items()}
            signals = _signals(ids, username)
            if signals:
                attributes["signals"] = signals
        findings.append(
            Finding(
                adapter=MaigretAdapter.name,
                kind=kind,
                polarity=Polarity.POSITIVE,
                entity_type=EntityType.ACCOUNT,
                entity_key=account_key(platform, username),
                entity_display=account_display(platform, username),
                confidence=confidence,
                attributes=attributes,
                artifact_sha256=artifact_sha256,
                artifact_locator=f"json:{json.dumps([site_name])}",
            )
        )
    return findings, stats
