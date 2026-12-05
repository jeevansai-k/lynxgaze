"""OWASP Amass adapter (https://github.com/owasp-amass/amass, Apache-2.0).

Verified behaviour of v5.1.3:

* ``amass enum`` is passive by default (``-passive`` is deprecated); ``-active``
  adds zone transfers and certificate grabs and is never passed. Brute forcing
  and name alterations are off unless asked for and are never passed either.
* ``-rigid`` keeps the enumeration to the given domain. It is always passed:
  without it Amass expands to related domains, which would leave the
  authorized scope.
* ``enum`` starts a collection engine in the background (HTTP API on
  127.0.0.1:4000) that stores results in ``$HOME/.config/amass/asset.db``; the
  ``-dir`` option does not reach that engine. The sandbox gives each run a
  private HOME, and stops the engine when ``enum`` exits.
* ``amass subs`` printed only the apex for a run whose database held 27 names,
  so this adapter reads the asset database (SQLite, read-only) directly.
* Amass resolves names through public DNS resolvers and runs PTR lookups on
  neighbouring addresses: DNS queries only, no connection to the hosts.

Evidence kept: Amass's session log (JSON lines) and a JSON export of the names,
addresses and DNS records read from the database.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, ClassVar

from lynxgaze.adapters.base import RunContext, SubprocessAdapter, redact_command
from lynxgaze.adapters.infra import in_domain, normalize_host, relation
from lynxgaze.classify import ensure_argv_safe
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    Polarity,
    RelationshipType,
    RunStatus,
    Seed,
    SeedType,
)

#: Names Amass resolved are strong evidence; names it only saw in a source less so.
RESOLVED_CONFIDENCE = 0.8
UNRESOLVED_CONFIDENCE = 0.5
_RR_A, _RR_NS, _RR_CNAME, _RR_MX, _RR_AAAA = 1, 2, 5, 15, 28

_EDGES_SQL = """
SELECT e.label,
       json_extract(e.content, '$.header.rr_type') AS rr_type,
       fe.natural_key, ft.name, te.natural_key, tt.name
FROM edge e
JOIN entity fe ON fe.entity_id = e.from_entity_id
JOIN entity te ON te.entity_id = e.to_entity_id
JOIN entity_type_lu ft ON ft.id = fe.etype_id
JOIN entity_type_lu tt ON tt.id = te.etype_id
"""
_FQDN_SQL = """
SELECT e.natural_key FROM entity e
JOIN entity_type_lu t ON t.id = e.etype_id WHERE t.name = 'fqdn'
"""


def read_asset_db(path: Path) -> dict[str, Any]:
    """Read names and DNS edges from an Amass asset database, read-only."""
    uri = f"file:{path}?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        names = sorted({normalize_host(r[0]) for r in conn.execute(_FQDN_SQL)})
        edges = [
            {
                "label": label,
                "rr_type": rr_type,
                "from": normalize_host(src),
                "from_type": src_type,
                "to": normalize_host(dst),
                "to_type": dst_type,
            }
            for label, rr_type, src, src_type, dst, dst_type in conn.execute(_EDGES_SQL)
        ]
    return {"names": names, "edges": edges}


def build_findings(
    graph: dict[str, Any], domain: str, artifact_sha256: str | None = None
) -> tuple[list[Finding], dict[str, int]]:
    names = [n for n in graph["names"] if in_domain(n, domain)]
    stats = {"names": len(names), "outside_domain": len(graph["names"]) - len(names)}
    by_name: dict[str, list[dict[str, Any]]] = {n: [] for n in names}
    resolved: set[str] = set()
    for edge in graph["edges"]:
        src = edge["from"]
        if edge["label"] != "dns_record" or src not in by_name:
            continue
        rr, dst = edge["rr_type"], edge["to"]
        if rr in (_RR_A, _RR_AAAA) and edge["to_type"] == "ipaddress":
            by_name[src].append(relation(RelationshipType.RESOLVES_TO, EntityType.IP, dst))
            resolved.add(src)
        elif rr == _RR_CNAME:
            by_name[src].append(relation(RelationshipType.ALIAS_OF, EntityType.HOSTNAME, dst))
            resolved.add(src)
        elif rr == _RR_NS:
            by_name[src].append(
                relation(RelationshipType.USES_NAMESERVER, EntityType.HOSTNAME, dst)
            )
        elif rr == _RR_MX:
            by_name[src].append(
                relation(RelationshipType.MAIL_HANDLED_BY, EntityType.HOSTNAME, dst)
            )
    stats["resolved"] = len(resolved)
    stats["dns_relations"] = sum(len(v) for v in by_name.values())

    findings = []
    for name, relations in sorted(by_name.items()):
        is_apex = name == normalize_host(domain)
        findings.append(
            Finding(
                adapter=AmassAdapter.name,
                kind=FindingKind.ASSET_DISCOVERED,
                polarity=Polarity.POSITIVE,
                entity_type=EntityType.DOMAIN if is_apex else EntityType.HOSTNAME,
                entity_key=name,
                entity_display=name,
                confidence=RESOLVED_CONFIDENCE if name in resolved else UNRESOLVED_CONFIDENCE,
                attributes={"resolved": name in resolved, "relations": relations},
                artifact_sha256=artifact_sha256,
                artifact_locator=f"json:names[{name}]",
            )
        )
    return findings, stats


class AmassAdapter(SubprocessAdapter):
    name: ClassVar[str] = "amass"
    description: ClassVar[str] = "Passive subdomain enumeration with DNS resolution (OWASP Amass)"
    seed_types = frozenset({SeedType.DOMAIN})
    methodology: ClassVar[str] = "resolved-enumeration"
    binary_name: ClassVar[str] = "amass"
    pinned_version: ClassVar[str | None] = "5.1.3"
    version_args: ClassVar[tuple[str, ...]] = ("-version",)

    def build_argv(self, binary: str, domain: str) -> list[str]:
        idle = int(self.options.get("idle_timeout_minutes", 3))
        return [
            binary,
            "enum",
            "-d",
            ensure_argv_safe(domain),
            "-rigid",
            "-timeout",
            str(idle),
            "-nocolor",
            "-silent",
        ]

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        binary = self.binary()
        if binary is None:
            return self.failed(None, f"{self.binary_name!r} not installed", ctx, RunStatus.SKIPPED)
        argv = self.build_argv(binary, seed.value)
        proc = await ctx.sandbox.run(argv, workdir=ctx.workdir, timeout=ctx.timeout)
        ctx.store_process_output(proc)

        amass_dir = ctx.workdir / "home" / ".config" / "amass"
        for log_file in sorted(amass_dir.glob("session-*.log")):
            ctx.store(log_file.read_bytes(), f"amass/{log_file.name}", "application/x-ndjson")
        db = amass_dir / "asset.db"
        if not db.is_file():
            reason = "timed out" if proc.timed_out else f"no asset database (exit {proc.exit_code})"
            return self.failed(
                proc, f"{reason}: {proc.stderr_tail()}", ctx, retryable=not proc.timed_out
            )
        try:
            graph = read_asset_db(db)
        except sqlite3.Error as exc:
            return self.failed(
                proc, f"cannot read the Amass database: {exc}", ctx, RunStatus.FAILED
            )
        export = json.dumps(graph, indent=1, sort_keys=True).encode("utf-8")
        artifact = ctx.store(export, "amass-graph.json", "application/json")
        findings, stats = build_findings(graph, seed.value, artifact.sha256)

        status = RunStatus.OK if proc.ok else RunStatus.PARTIAL
        error = None
        if status is RunStatus.PARTIAL:
            why = "timed out" if proc.timed_out else f"exit code {proc.exit_code}"
            error = f"results read but tool {why}: {proc.stderr_tail(500)}"
        return AdapterResult(
            status=status,
            findings=findings,
            artifacts=list(ctx.stored),
            error=error,
            command=redact_command(argv),
            exit_code=proc.exit_code,
            stats=stats,
        )
