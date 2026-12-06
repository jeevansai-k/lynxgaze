# Lynx Gaze: verification report and plan

Status: approved 2026-12-05. Licence decision: **Apache-2.0**. Done: M0, M1, M2 (0.2.0), M3 (0.3.0), M4 (0.4.0), M5 (0.5.0), M6 (0.6.0), M7 (0.7.0, without SpiderFoot; see below). Changed in
M6: HTMX was dropped; the only dynamic part, status polling, is a few lines of
`app.js`, which keeps third-party browser code to Cytoscape.js alone.

## Phase 0: upstream verification (2026-12-05)

Method: GitHub search API for licence, archived flag and stars; a shallow clone of
each default branch for the last commit date and the number of commits in the
previous 12 months; LICENSE, README and CLI flag definitions read from source.
"Last commit" is the newest commit on the default branch, which can differ from
GitHub's `pushed_at`.

| Tool / repo | Licence | Last commit (12-mo commits) | Archived | Install | Output | Keys / limits | Verdict |
|---|---|---|---|---|---|---|---|
| Sherlock `sherlock-project/sherlock` | MIT | 2026-12-02 (63) | No | pip `sherlock-project` 0.16.2 | CSV, XLSX, TXT, stdout. `--json` is an input flag | None; hundreds of sites | **Keep** |
| Maigret `soxoj/maigret` | MIT | 2026-12-05 (822) | No | pip `maigret` 0.6.7 | JSON (simple/ndjson), CSV, HTML, PDF, TXT, XMind | None. Force off: `--cloudflare-bypass`, `--permute`, `--ai`, recursion, auto-update | **Keep** |
| WhatsMyName `WebBreacher/WhatsMyName` | CC BY-SA 4.0 (data) | 2026-11-09, "Close the WhatsMyName project" | **Yes** | Data file only (691 sites, frozen) | JSON dataset | None | **Demote**: optional, off by default |
| Holehe `megadose/holehe` | GPL-3.0 | 2024-09-10 (0) | No, dormant | pip `holehe` | stdout, CSV | None. Tries password recovery by default | **Keep with caution**: subprocess only, `--only-used --no-password-recovery` |
| theHarvester `laramies/theHarvester` | GPL-2.0-only | 2026-12-04 (906) | No | uv/Docker; Python >= 3.14 | JSON, JSONL, XML | Many sources need keys; active modes; credential/stealer sources | **Keep**, passive allowlist only |
| OWASP Amass `owasp-amass/amass` | Apache-2.0 | 2026-10-25 (254), v5.1.3 | No | Go binary / Docker | Text, asset DB; no JSON flag in v5 | Optional keys | **Keep (M4)**; engine model untested |
| Recon-ng `lanmaster53/recon-ng` | GPL-3.0 | Code: 2024-11-01 | No | git + pip | Workspace DB | Most modules need keys | **Drop** |
| SpiderFoot `smicallef/spiderfoot` | MIT | 2023-11-05 | No | — | — | — | **Replace** |
| SpiderFoot fork `poppopjmp/spiderfoot` | MIT | 2026-06-02 (376), v6.1.0 | No | Docker Compose (5+ services) | REST/GraphQL | Module keys | **Optional, M7**, via API; re-check health first |
| ExifTool `exiftool/exiftool` | Perl terms (Artistic or GPL) | 2026-12-03, 13.65 | No | Pinned tarball | JSON (`-json`) | None | **Keep (M7)**, sandboxed, no network |
| Kamerka `woj-ciech/Kamerka-GUI` | MIT | 2026-06-07 (20) | No | Django + Celery app | Web UI | Shodan, Google Maps, Whois XML keys; exploit helpers | **Drop** |
| OSINT Framework | MIT | 2026-10-22 | No | — | — | — | Link only |
| awesome-osint | CC BY-SA 4.0 | 2026-11-29 | No | — | — | — | Link only |
| Shodan `achillean/shodan-python` | MIT | 2023-12-16 | No | — | REST JSON | Key, credits | Direct REST adapter (M5) |
| Censys | Apache-2.0 / new SDK MIT | 2026-08-28 / 2026-12-05 | No | — | REST JSON | Key; Search v1/v2 deprecation notice | Platform API adapter (M5) |
| VirusTotal `VirusTotal/vt-py` | Apache-2.0 | 2025-10-28 | No | — | REST JSON | Key; small free quota (unverified) | REST adapter (M5) |
| TinEye `TinEye/pytineye` | MIT | 2023-09-25 | No | — | REST JSON | Paid | Optional adapter (M5), untested without key |
| Maltego CE | Proprietary | — | — | — | — | — | Not integrated; GraphML/CSV export |

Phone seeds use `python-phonenumbers` (Apache-2.0) offline. Name seeds run no tools.

Not verified: vendor API rate limits; Amass v5 headless engine behaviour; Holehe
module pass rate; why the original SpiderFoot repo was pushed in 2026-04; Maltego
import formats.

### Licensing rule

Lynx Gaze is Apache-2.0. GPL tools (theHarvester GPL-2.0-only, Holehe GPL-3.0,
ExifTool Artistic/GPL) are **only ever executed as separate programs**: arguments
in, files or stdout out. They are never imported or linked. `tests/unit/test_license_boundary.py`
enforces this. A published Docker image that contains GPL programs must ship their
licence texts and corresponding source (or a written offer); see
`THIRD_PARTY_NOTICES.md`. CC BY-SA data is downloaded at build time, pinned and
credited, never relicensed.

## Phase 1: architecture

```
  CLI (Typer)                 Web UI (FastAPI + Jinja2 + Cytoscape.js)       [M6]
        \______________  _____________/
                       \/
   ┌──────────────── Core engine (async Python library) ────────────────┐
   │ Guardrails: consent · scope · purpose · audit log · retention       │
   │ Classify → Policy → Route → Cache → Run → Normalize → Dedupe →       │
   │ Score → Correlate → Store → Report                                  │
   └───────────┬──────────────────────────────┬─────────────────────────┘
       Sandboxed subprocess runner     HTTP client + per-host rate limit [M2+]
   Storage: SQLAlchemy → SQLite (CLI) / Postgres (Compose)
   Raw output: content-addressed store (sha256)
```

* **Adapters** implement `can_handle(seed_type)`, `run(seed, ctx) -> AdapterResult`
  (findings + raw artifacts + status) and `health()`. They are discovered through
  the `lynxgaze.adapters` entry-point group.
* **Execution**: asyncio; per-adapter timeout with process-group kill; argv only,
  never a shell; seeds validated and passed after `--`; cleared environment;
  rlimits via `prlimit`; output size cap; per-run temp home directory.
* **Job queue**: in-process for the CLI; a Postgres table claimed with
  `FOR UPDATE SKIP LOCKED` by one worker in Compose (M6). No Celery or Redis.
* **Pivoting**: off by default. Never automatic for person-centric seeds. In-scope
  infrastructure seeds may opt into depth 1 (M4).
* **Scoring**: per-adapter base reliability (documented judgment, to be calibrated),
  noisy-OR combination with a discount for tools that share a method. Status:
  `unverified` (one tool), `corroborated` (two or more tools), `contested`
  (tools disagree), `analyst_confirmed` (human only).
* **Failure isolation**: every adapter call has its own error boundary; a scan
  ends `completed` or `completed_degraded`, never fails because one tool broke.

## Milestones

| # | Scope | Acceptance |
|---|---|---|
| M0 ✅ | Tooling, config, logging, classification, DB + migrations, artifact store, consent, scope, audit log, CLI basics | `lynx init/classify/audit/scope` work; tests, ruff, mypy pass |
| M1 ✅ | Username → Sherlock + Maigret → normalize, dedupe, score → JSON, GraphML, HTML | Real and recorded runs; one tool failing yields `completed_degraded`; cache reuse; schema-validated JSON; Docker image |
| M2 ✅ | `lynx doctor`, circuit breaker, retries, rate limiter, PDF, retention purge, `forget` | Timeouts, backoff and purge proven by tests |
| M3 ✅ | Holehe (safe flags), phonenumbers, WhatsMyName optional | Password recovery never enabled (test) |
| M4 ✅ | Amass passive, theHarvester passive, RDAP + DNS | Out-of-scope refused; blocked sources cannot be enabled |
| M5 ✅ | Shodan, Censys Platform, VirusTotal, TinEye | Mocked API tests; live use untested until keys exist |
| M6 ✅ | FastAPI, worker, Postgres, auth, dashboard, `docker compose up`, depth-1 infrastructure follow-ups | Playwright smoke test; hostile tool output escaped |
| M7 ✅ | ExifTool image seeds, dashboard uploads; SpiderFoot not added (re-check below) | Size limits; no network for ExifTool |

## SpiderFoot re-check (2026-12-06)

The plan made SpiderFoot conditional on a fresh health check of the
`poppopjmp/spiderfoot` fork. Checked from a shallow clone of its default branch:

* Licence MIT. Default branch at tag `v6.1.0`, last commit 2026-06-02: no
  commits in the six months since.
* No published container images: even the "core" deployment (PostgreSQL,
  Redis, API, Celery worker, frontend) builds three images from source; the
  full stack is 23+ containers, including AI agents, an LLM gateway, Qdrant and
  MinIO.
* 311 module files, including breach and leaked-credential sources
  (`sfp_dehashed`, `sfp_haveibeenpwned`, `sfp_intelx`, `sfp_leakix`) that
  Lynx Gaze's ethics exclude, so every scan would need a strict module
  allowlist that the fork's API would have to enforce.
* Most of its passive infrastructure modules duplicate tools Lynx Gaze already
  runs (DNS, certificate transparency, RDAP/WHOIS, Shodan, VirusTotal).

Decision: not integrated in 0.7.0. Running a dormant, 5-to-23-container
platform beside Lynx Gaze, and testing an adapter against it, costs more than
the little it would add. It can be revisited if the fork becomes active again or
publishes images; an adapter would use its REST API (`POST /scans`,
`GET /scans/{id}/events`) with an allowlist of passive infrastructure modules.

## Risk register

| Risk | L / I | Mitigation |
|---|---|---|
| Misuse for stalking or doxxing | H / H | Purpose + audit, no automatic person pivots, excluded features, rate limits |
| Upstream tools breach site terms | M / M | Bypass flags off, passive sources, rate limits |
| Personal data under DPDP / GDPR | H / M | Retention, minimization, `forget` |
| GPL code imported into Apache code | M / H | Process boundary + CI test |
| Argument injection through a seed | M / H | No shell, validation, `--`, hostile-seed tests |
| Hostile scraped content (XSS) | H / H | Autoescape, CSP, raw output as text |
| Supply chain | M / H | Hash-locked deps, pinned tools, update flags off |
| API key leakage | M / H | Env-only secrets, log redaction |
| Malicious image files | M / H | Latest ExifTool, sandbox, no network, size cap |
| SSRF | M / H | No arbitrary server-side fetches; redirects followed only to public https hosts (RDAP); tools' own redirects need an egress rule on cloud hosts |
| Upstream breakage / dormancy | H / M | Degraded mode, recorded-output parser tests, swappable adapters |
| False positives on usernames | H / H | `unverified` default, corroboration rules, evidence links |
| Conflating different people | H / H | Only "same handle" relationships |
| Operator IP blocked | H / M | Concurrency caps, backoff, proxy option |
| Irreproducible results | M / M | Tool version, command line and sha256 of raw output stored |
