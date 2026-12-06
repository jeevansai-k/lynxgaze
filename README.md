# Lynx Gaze

Lynx Gaze is an open-source OSINT workspace. You give it one seed (a username,
email address, phone number, domain, IP address, URL or image) and it runs every
relevant open-source tool in parallel, merges their results into one entity
graph, scores how much the tools agree, and writes one report. Guardrails are
built in: terms acceptance, a recorded purpose for every scan, authorized
scopes, a tamper-evident audit log and a retention limit. Use it from the
command line, or from a web dashboard with logins, a scan queue and an entity
graph.

**Status: milestone M7 (0.7.0).** The plan,
the verified tool inventory and the roadmap are in [docs/PLAN.md](docs/PLAN.md).
Read [ETHICS.md](ETHICS.md) before use.

## Quick start with Docker

```bash
cp .env.example .env        # set LYNX_DB_PASSWORD and LYNX_SECRET_ADMIN_PASSWORD
docker compose up -d --build
```

Open <http://127.0.0.1:8000>, log in as `admin` with the password from `.env`,
accept the terms and queue a scan. Compose runs PostgreSQL, the dashboard and a
scan worker; change the admin password under your user name in the dashboard
and remove it from `.env`. Add accounts with
`docker compose run --rm lynx user add <name> --role analyst`.

The command line uses the same database:

```bash
docker compose run --rm lynx init          # accept the terms for the CLI operator
docker compose run --rm lynx scan <username> \
  --purpose "Checking our brand handle for impersonation" \
  --legal-basis own_assets
```

Every container runs as a non-root user with a read-only filesystem and no
Linux capabilities; the dashboard listens on 127.0.0.1 only and the database is
not published. Behind a TLS-intercepting proxy, build with
`docker build --secret id=extra_ca,src=/path/to/proxy-ca.crt .`.

## Quick start without Docker (development)

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
scripts/install-tools.sh /opt/lynx-tools        # all pinned tools and data (needs write access)
uv run lynx init
uv run lynx tools                               # health of every tool
uv run lynx scan mozilla -p "Brand presence check for our org" -l own_assets
```

To install the tools somewhere else, pass another prefix and set
`sandbox.tools_bin_dirs` (or `LYNX_SANDBOX__TOOLS_BIN_DIRS='["<prefix>/bin"]'`).

## What each seed type runs

| Seed | Tools | Notes |
|---|---|---|
| username | Sherlock, Maigret, WhatsMyName (off by default) | WhatsMyName's dataset was archived on 2026-11-09; enable it with `adapters.whatsmyname.enabled: true` or `LYNX_ADAPTERS__WHATSMYNAME__ENABLED=true` |
| email | Holehe | Always with `--no-password-recovery`; its positives are weak evidence |
| phone | phoneinfo | Offline numbering-plan facts only (region, line type, original carrier, time zones); no reverse lookup |
| domain | Amass, theHarvester, dnsrecords, rdap (+ VirusTotal, Shodan with keys) | Must be inside an active scope. Passive only: Amass `-rigid`, theHarvester restricted to passive keyless infrastructure sources; discovered hosts are never contacted |
| IP | dnsrecords (PTR), rdap (+ Shodan, Censys, VirusTotal with keys) | Must be inside an active scope (CIDR) |
| URL | VirusTotal (with key) | Lookup only; nothing is submitted |
| image | ExifTool (offline); TinEye (with key, off by default) | ExifTool keeps camera, software, dates and authorship; GPS and serial numbers are withheld unless enabled. TinEye uploads the image; enable explicitly. In the dashboard, upload the file |
| name | none | Classified, policy-checked and audited |

### Optional API keys

Shodan, Censys, VirusTotal and TinEye run only when their key is set, as an
environment variable (never in the config file):

```bash
export LYNX_SECRET_SHODAN_API_KEY=...       # IP hosts; domains with domain_lookup: true
export LYNX_SECRET_CENSYS_API_TOKEN=...     # Censys Platform personal access token
export LYNX_SECRET_VIRUSTOTAL_API_KEY=...
export LYNX_SECRET_TINEYE_API_KEY=...       # also set adapters.tineye.enabled: true
```

Without a key a tool shows as `not_configured` in `lynx tools`, is left out of
scans, and does not mark scans as degraded. Docker Compose passes these
variables through from your shell. Each API tool has a `daily_request_limit`
(default: Shodan 100, Censys 100, VirusTotal 450, TinEye 25) and VirusTotal is
limited to 4 requests per minute, so a scan cannot run up a bill or exceed a
free quota.

Results on adult, dating, health, religious and political platforms are never
collected or stored, by any tool (see [ETHICS.md](ETHICS.md)).

## Web dashboard

`lynx web` serves the dashboard (default <http://127.0.0.1:8000>); scans queued
there are run by `lynx worker`, or by the web process itself with
`lynx web --worker`. Both can share SQLite on one machine; use PostgreSQL
(`database_url: postgresql+psycopg://...`, password in `LYNX_DATABASE_URL`) when
they run in separate containers.

* **Accounts**: `lynx user add NAME [--role admin]`, `lynx user list|disable|enable|passwd`.
  Analysts see and run their own scans; admins also see every scan and the
  audit log. Each user accepts the terms once, and appears in the audit log
  under their own name. Five wrong passwords lock an account for 15 minutes.
* **Scans**: the form takes the same inputs as `lynx scan`. The page updates
  while the scan runs, then shows each tool's status, a graph of the results
  (the 300 highest-scoring), a table of results with every finding, the raw
  tool output, and JSON, GraphML, HTML and PDF downloads. Running scans can be
  cancelled; finished scans deleted with their evidence. Downloads and views of
  raw output are written to the audit log.
* **Security**: tool output is treated as hostile. Pages are autoescaped and
  served with a strict Content Security Policy (no inline script or style),
  raw output is served as plain text in a sandbox, forms carry CSRF tokens and
  cross-origin posts are refused. Sessions are server-side with HttpOnly,
  SameSite=Strict cookies. There is no built-in TLS: for access from other
  machines, put a TLS reverse proxy in front, set `web.secure_cookies: always`
  and list the proxy in `web.trusted_proxies`.

## Commands

| Command | What it does |
|---|---|
| `lynx init [--accept-terms] [--write-config FILE]` | Create the database, accept the terms, or write an example config |
| `lynx classify SEED` | Detect the seed type and normalized value (offline) |
| `lynx scan SEED -p PURPOSE -l BASIS [--tool T] [--no-cache] [--pivot] [-f json,graphml,html,pdf]` | Run all applicable tools and write reports; `--pivot` also scans the in-scope hosts found (domain and IP seeds, depth 1) |
| `lynx web [--host H] [--port P] [--worker]` | Serve the web dashboard |
| `lynx worker [--concurrency N] [--once]` | Run the scans queued from the dashboard |
| `lynx user add\|list\|disable\|enable\|passwd` | Manage dashboard accounts |
| `lynx tools [--reset-breaker NAME\|all]` | List adapters, their seed types, health and circuit-breaker state |
| `lynx doctor [--json]` | Check config, storage, database schema, audit chain, sandbox, tools and PDF support |
| `lynx purge [--dry-run]` | Delete scans whose retention period has ended (also runs before every scan) |
| `lynx forget VALUE [--dry-run] [--yes]` | Erase everything stored about a username, email, ... (erasure requests) |
| `lynx scans` / `lynx report SCAN_ID` | List scans / re-export a scan's reports |
| `lynx audit log` / `lynx audit verify` | Show the audit log / check its hash chain |
| `lynx scope list` / `lynx scope check SEED` | Show scopes / test whether a seed is in scope |
| `lynx schema` | Print the JSON Schema of the JSON report |

Legal bases: `own_assets`, `authorized_engagement`, `research_journalism`,
`self_lookup`, `other`.

## What you get

For each scan, in `data/reports/<scan-id>/`:

* **JSON**: scan metadata, every tool run (version, exact command, status, raw
  output sha256), entities with score and status, findings with a pointer to the
  exact line of raw output, and relationships. Schema: [docs/report.schema.json](docs/report.schema.json).
* **GraphML**: the entity graph, for Gephi, yEd, networkx or Maltego import.
* **HTML**: a self-contained, script-free report.
* **PDF**: a compact printable summary (A4). Needs the Pango library, which the
  Docker image includes; without it the other formats are still written.

Raw tool output is stored once per content hash under `data/artifacts/`, so
every result can be traced back to its evidence. How scores and statuses work:
[docs/scoring.md](docs/scoring.md).

## Configuration

`lynx init --write-config lynxgaze.yaml` writes a commented example. The file is
found via `--config`, `$LYNX_CONFIG`, `./lynxgaze.yaml` or
`~/.config/lynxgaze/config.yaml`. Every setting can be overridden with an
environment variable, e.g. `LYNX_RETENTION_DAYS=14` or
`LYNX_ADAPTERS__MAIGRET__OPTIONS__TOP_SITES=100`. Secrets are never read from
the file; they come from `LYNX_SECRET_<NAME>` variables only.

Domain, IP and URL seeds must match a configured scope (an organization's own
assets or an engagement with an authorization reference) unless
`scope.enforcement` is set to `permissive`.

## How it works

```
seed → classify → policy (consent, purpose, scope) → route to adapters
     → run in parallel, each sandboxed with its own timeout → normalize
     → dedupe → score → correlate → store (SQLite/Postgres + raw artifacts) → report
```

* Each tool runs as a separate process: argv only (never a shell), the seed
  after `--`, a cleared environment with a private HOME, `prlimit` resource
  limits, an output cap, and a process-group kill on timeout.
* One broken tool never fails a scan. The scan ends `completed` or
  `completed_degraded`, and the report shows which tool failed and why.
* Same tool + same version + same seed + same options within
  `cache_ttl_hours` reuses the stored result.
* A failure the adapter marks as transient (for example, the tool exited
  before writing a report) is retried with exponential backoff. Timeouts and
  malformed output are not retried.
* After `circuit_breaker.failure_threshold` consecutive failures a tool is
  skipped for `cooldown_minutes`; then one trial run decides whether it is back.
  `lynx tools --reset-breaker` closes it by hand.
* A Sherlock run where at least 80% of site checks were inconclusive (network or
  proxy trouble) is reported as `partial`, so the scan shows as degraded.
* Dashboard scans are queued in the database. A worker claims each job once
  (`FOR UPDATE SKIP LOCKED` on PostgreSQL), checks consent and scope again,
  sends heartbeats, and stops a scan when it is cancelled. A job whose worker
  died is marked failed after `worker.stale_after_seconds`.
* With `--pivot` (or the dashboard checkbox), the domains, hostnames and IPs a
  domain or IP scan finds are scanned as well, once, but only those in the same
  authorized scope, at most `pivot.max_children`. Person-centric seeds never
  pivot.

## Retention and erasure

* Each scan expires `retention_days` after it starts (default 30). Expired scans
  are deleted automatically before the next scan, or with `lynx purge`.
* Deletion covers findings, raw tool output no other scan still uses, entities,
  and the scan's report folder in the data directory. On SQLite, deleted
  content is overwritten (`secure_delete`) and the write-ahead log is
  checkpointed.
* The audit log keeps every event, but the personal data in it (seed, purpose,
  export paths) is erased when the scan expires. The hash chain still verifies,
  because each event hashes a salted digest of that data rather than the data.
* `lynx forget VALUE` erases every scan run on that value or that found or
  mentioned it, for erasure requests. The audit log records that an erasure
  happened, not the value.
* Reports you copied out of the data directory are your responsibility.

Writing a new tool adapter: [docs/adapters.md](docs/adapters.md).

## Development

```bash
uv sync
uv run pytest                 # unit + offline end-to-end tests (no network)
uv run pytest -m network      # live tests against the real tools and websites
uv run pytest -m browser      # dashboard smoke test in Chromium (Playwright)
LYNX_TEST_DATABASE_URL=postgresql+psycopg://user:pw@127.0.0.1/postgres uv run pytest
                              # the suite against PostgreSQL (one throwaway database per test)
uv run ruff format --check src tests && uv run ruff check src tests && uv run mypy
```

The offline tests drive the real adapters with fake tool binaries that replay
recorded output (`tests/fixtures/`), including crashes, hangs and changed
output formats.

## Known limitations (M7)

* The Shodan, Censys, VirusTotal and TinEye adapters were built from the vendors'
  official client libraries and tested against mocked responses only: no API
  keys were available. Live behaviour is untested until you add a key
  (`uv run pytest -m network` then runs one request per tool).
* Name seeds run no tools.
* Image metadata is easy to edit or strip: ExifTool's results describe the file,
  they do not prove where, when or by whom a picture was taken.
* SpiderFoot is not integrated. The plan made it conditional on a fresh health
  check, which it did not pass; see docs/PLAN.md.
* The dashboard has no JSON API or API tokens; automation uses the CLI.
* Login lockout is per account, not per client address, and there is no
  two-factor login. There is no built-in TLS (see Web dashboard).
* Amass's collection engine listens on 127.0.0.1:4000, so only one Amass run can
  happen per machine at a time; two Lynx Gaze processes scanning domains at once
  would clash. Within one process, runs are serialized.
* theHarvester's certificate-transparency sources return everything ever issued
  under a domain; for busy domains that is thousands of names, most
  `unverified`. Names confirmed by Amass's DNS resolution are `corroborated`.
* In the development sandbox, DNS answers other than A/AAAA were filtered, so
  NS/MX/TXT/CAA/SOA/PTR handling was verified with mocked answers only.
* PDF reports of large domain scans are long; use the JSON or GraphML export
  for analysis.
* Holehe is unmaintained (last commit 2024-09). On a reserved address that nobody
  owns it reported 11 sites as "used", so its results are low-confidence and
  stay `unverified` unless another tool agrees. It also contacts PyPI on every
  run to look for updates (Lynx Gaze blocks the update itself).
* WhatsMyName's detections are frozen; in a live check about 44% of sites gave
  an unexpected response. It is off by default.
* A Holehe or WhatsMyName check that a site blocks or rate-limits is reported as
  inconclusive, never as "not registered".
* Confidence values are uncalibrated judgment calls (see docs/scoring.md).
* The per-host rate limiter applies to the WhatsMyName checker. Sherlock,
  Maigret and Holehe make their own requests, so Lynx Gaze limits them by
  concurrency instead (`max_concurrent_runs`, Maigret's `max_connections`).
* Maigret only reports found accounts, so a Maigret run broken by network
  trouble cannot be told apart from one that found little.
* Audit events written by 0.1.0 store the seed in plain text and cannot be
  erased by retention (see CHANGELOG.md).
* Purge also runs on every scan; with very large data directories this adds
  start-up time (not measured).
* Tools have normal network access; there is no per-tool network namespace.
* The CLI's operator name is self-declared (`operator` or the OS user name);
  dashboard users log in.
* Sherlock runs with its bundled site list (`--local`), so its online
  exclusion list is not applied. Sherlock still makes one update check to
  GitHub at start-up; it has no flag to disable that.
* Results depend on the network you scan from: many sites block automated
  requests, which Lynx Gaze reports as inconclusive.
* The Docker image (about 1.6 GB: two Python runtimes with the tools' virtualenvs,
  Amass, PDF libraries) was built and tested on linux/amd64 only.

## Licence

Apache-2.0 ([LICENSE](LICENSE)). The tools Lynx Gaze runs are separate programs
under their own licences; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
