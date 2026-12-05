"""theHarvester adapter (https://github.com/laramies/theHarvester, GPL-2.0-only).

Run only as a separate program, from its own virtualenv with Python 3.14.

theHarvester 5.0.0 classifies every source by activity (P0 passive, P1 DNS,
P2 direct contact with the target) and by what it returns (subdomains, IPs,
ASNs, URLs, emails, people, breaches). Lynx Gaze allows only sources that are
passive, need no API key, and return infrastructure data. The list below is a
hard limit: a configured source outside it is refused, so breach, people and
employee-email sources can never be enabled. Active options (DNS brute force,
takeover checks, screenshots, API scans, virtual-host probing, /24 PTR sweeps,
hostname resolution) are never passed.

Results come from the JSONL output, which names the sources behind every value
and records each source's status. Only hostnames inside the seed domain are
kept.

theHarvester's HTTP client does not read proxy environment variables. When a
proxy is configured, the adapter writes it into theHarvester's own
``proxies.yaml`` in the run's private HOME and passes ``-p``.
"""

from __future__ import annotations

import json
import os
from typing import Any, ClassVar
from urllib.parse import urlsplit

from lynxgaze.adapters.base import RunContext, SubprocessAdapter, redact_command
from lynxgaze.adapters.infra import in_domain, is_ip, normalize_host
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

#: Passive (P0), keyless sources that return only subdomains, IPs, ASNs or URLs,
#: per theHarvester 5.0.0's source catalog. Nothing else can be enabled.
ALLOWED_SOURCES: frozenset[str] = frozenset(
    {
        "arquivo",
        "certspotter",
        "commoncrawl",
        "crt-name",
        "crtsh",
        "hackertarget",
        "otx",
        "rapiddns",
        "robtex",
        "scanmalware",
        "shodanct",
        "sourcegraph",
        "subdomainapi",
        "subdomaincenter",
        "thc",
        "urlscan",
        "waybackarchive",
    }
)
DEFAULT_SOURCES = tuple(sorted(ALLOWED_SOURCES))
_KEPT_TYPES = {"hostname", "ip", "asn", "url"}
MOSTLY_FAILED_RATIO = 0.8


def hostname_confidence(source_count: int) -> float:
    """Names seen by more of theHarvester's sources are more likely to be real."""
    return min(0.7, 0.4 + 0.1 * max(0, source_count - 1))


def _proxy_entry() -> str | None:
    """host:port (with credentials if any) of the HTTPS proxy, for proxies.yaml."""
    url = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if not url:
        return None
    parts = urlsplit(url if "://" in url else f"http://{url}")
    if not parts.hostname or not parts.port:
        return None
    auth = f"{parts.username}:{parts.password}@" if parts.username else ""
    return f"{auth}{parts.hostname}:{parts.port}"


class TheHarvesterAdapter(SubprocessAdapter):
    name: ClassVar[str] = "theHarvester"
    description: ClassVar[str] = (
        "Passive subdomains, IPs and ASNs from keyless sources (theHarvester)"
    )
    seed_types = frozenset({SeedType.DOMAIN})
    methodology: ClassVar[str] = "passive-aggregation"
    binary_name: ClassVar[str] = "theHarvester"
    pinned_version: ClassVar[str | None] = "5.0.0"
    version_args: ClassVar[tuple[str, ...]] = ("-h",)

    def sources(self) -> tuple[list[str], list[str]]:
        """(allowed sources to use, refused sources from the config)."""
        wanted = [str(s).strip() for s in self.options.get("sources") or DEFAULT_SOURCES]
        refused = [s for s in wanted if s not in ALLOWED_SOURCES]
        return [s for s in wanted if s in ALLOWED_SOURCES], refused

    def build_argv(self, binary: str, domain: str, out_prefix: str, use_proxy: bool) -> list[str]:
        sources, refused = self.sources()
        if refused:
            raise ValueError(f"refused theHarvester sources: {', '.join(refused)}")
        argv = [
            binary,
            "-d",
            ensure_argv_safe(domain),
            "-q",
            "-l",
            str(int(self.options.get("limit", 500))),
            "-b",
            ",".join(sources),
            "-f",
            out_prefix,
        ]
        if use_proxy:
            argv.append("-p")
        return argv

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        _, refused = self.sources()
        if refused:
            return AdapterResult(
                status=RunStatus.FAILED,
                error=(
                    f"refused theHarvester source(s) {', '.join(refused)}: only passive, keyless "
                    "sources that return infrastructure data can be used"
                ),
            )
        binary = self.binary()
        if binary is None:
            return self.failed(None, f"{self.binary_name!r} not installed", ctx, RunStatus.SKIPPED)
        proxy = _proxy_entry()
        if proxy:
            conf = ctx.workdir / "home" / ".theHarvester"
            conf.mkdir(parents=True, exist_ok=True)
            (conf / "proxies.yaml").write_text(f"http:\n    - {proxy}\n")
        out_prefix = ctx.workdir / "out" / "harvest"
        out_prefix.parent.mkdir(parents=True, exist_ok=True)
        argv = self.build_argv(binary, seed.value, str(out_prefix), bool(proxy))
        proc = await ctx.sandbox.run(argv, workdir=ctx.workdir, timeout=ctx.timeout)
        ctx.store_process_output(proc)

        jsonl = out_prefix.with_suffix(".jsonl")
        if not jsonl.is_file():
            reason = "timed out" if proc.timed_out else f"no JSONL report (exit {proc.exit_code})"
            return self.failed(
                proc, f"{reason}: {proc.stderr_tail()}", ctx, retryable=not proc.timed_out
            )
        try:
            records = [json.loads(line) for line in jsonl.read_text().splitlines() if line.strip()]
        except json.JSONDecodeError as exc:
            return self.failed(proc, f"unexpected JSONL format: {exc}", ctx, RunStatus.FAILED)
        kept = [r for r in records if r.get("type") in _KEPT_TYPES | {"summary"}]
        evidence = "".join(json.dumps(r, sort_keys=True) + "\n" for r in kept)
        artifact = ctx.store(evidence.encode("utf-8"), "harvest.jsonl", "application/x-ndjson")
        findings, stats = parse_records(kept, seed.value, artifact.sha256)
        stats["dropped_personal_records"] = len(records) - len(kept)

        status = RunStatus.OK if proc.ok else RunStatus.PARTIAL
        error = None
        if status is RunStatus.PARTIAL:
            why = "timed out" if proc.timed_out else f"exit code {proc.exit_code}"
            error = f"report written but tool {why}: {proc.stderr_tail(500)}"
        elif stats["sources"] and stats["sources_failed"] / stats["sources"] >= MOSTLY_FAILED_RATIO:
            status = RunStatus.PARTIAL
            error = f"{stats['sources_failed']} of {stats['sources']} sources failed"
        return AdapterResult(
            status=status,
            findings=findings,
            artifacts=list(ctx.stored),
            error=error,
            command=redact_command(argv),
            exit_code=proc.exit_code,
            stats=stats,
        )


def parse_records(
    records: list[dict[str, Any]], domain: str, artifact_sha256: str | None = None
) -> tuple[list[Finding], dict[str, int]]:
    stats = {
        "hostnames": 0,
        "outside_domain": 0,
        "ips": 0,
        "asns": 0,
        "urls": 0,
        "sources": 0,
        "sources_failed": 0,
    }
    findings: list[Finding] = []
    apex = normalize_host(domain)
    for line_number, record in enumerate(records, start=1):
        kind = record.get("type")
        if kind == "summary":
            executions = record.get("source_executions") or []
            stats["sources"] = len(executions)
            stats["sources_failed"] = sum(1 for e in executions if e.get("status") == "failed")
            continue
        value = str(record.get("value") or "").strip()
        sources = sorted({str(s) for s in record.get("sources") or []})
        locator = f"jsonl:line={line_number}"
        if kind == "hostname":
            host = normalize_host(value)
            if not in_domain(host, apex):
                stats["outside_domain"] += 1
                continue
            stats["hostnames"] += 1
            etype = EntityType.DOMAIN if host == apex else EntityType.HOSTNAME
            entity, confidence = (etype, host), hostname_confidence(len(sources))
        elif kind == "ip" and is_ip(value):
            stats["ips"] += 1
            # Often from reverse-IP lookups that include shared hosting: weak.
            entity, confidence = (EntityType.IP, value), 0.3
        elif kind == "asn" and value.upper().startswith("AS"):
            stats["asns"] += 1
            entity, confidence = (EntityType.ASN, value.upper()), 0.4
        elif kind == "url" and value.startswith(("http://", "https://")):
            if not in_domain(urlsplit(value).hostname or "", apex):
                stats["outside_domain"] += 1
                continue
            stats["urls"] += 1
            entity, confidence = (EntityType.URL, value), 0.4
        else:
            continue
        findings.append(
            Finding(
                adapter=TheHarvesterAdapter.name,
                kind=FindingKind.ASSET_DISCOVERED,
                polarity=Polarity.POSITIVE,
                entity_type=entity[0],
                entity_key=entity[1],
                entity_display=entity[1],
                confidence=confidence,
                attributes={"sources": sources},
                artifact_sha256=artifact_sha256,
                artifact_locator=locator,
            )
        )
    return findings, stats
