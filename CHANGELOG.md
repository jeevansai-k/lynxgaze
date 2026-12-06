# Changelog

All notable changes. Versions follow semantic versioning; before 1.0, minor
versions may change the database schema (migrations run automatically).

## 0.7.2 (2026-12-06) — website and README

### Added
- Project website in `site/`, published to GitHub Pages by the `site`
  workflow, and a browser test that checks it (console errors, CSP violations,
  missing files, in-page links).

### Changed
- README rewritten: quick start, step-by-step installation, usage, guardrails,
  architecture and known limitations.

### Fixed
- Result graphs with more than 150 nodes were laid out as an unreadable grid;
  large graphs now form rings around the seed, with labels shown when zoomed in.

## 0.7.1 (2026-12-06) — security fixes

From a security assessment of the whole project
([docs/security-assessment-2026-12.md](docs/security-assessment-2026-12.md)).

### Fixed
- RDAP followed any redirect a registry sent (SSRF): now only https to public
  addresses, checked hop by hop, at most five.
- The data directory was readable by other local users: created with mode 700
  (also the Docker image's `/data` volume), `lynx doctor` warns otherwise.
- The Docker image now applies Debian security updates and no longer contains
  pip and its vendored libraries.
- Maigret's soupsieve raised to 4.1.4 (CVE-2026-126190, -126191, -126193).
- Failed logins are throttled per client address; forms other than the scan
  form are limited to 64 KiB; the post-login redirect refuses control
  characters; the sandboxed report and raw-output pages set every CSP directive
  that has no fallback.
- CLI output escapes terminal control sequences and bidi overrides that tool
  output might carry.
- A 512-character path-like seed crashed classification; the dashboard no
  longer checks typed text against local files at all.

### Added
- CI job `security`: pip-audit over every lock, gitleaks over the history,
  Bandit.

## 0.7.0 (2026-12-06) — M7: image metadata

### Added
- ExifTool 13.65 for image seeds, offline. Installed from the release tarball
  (sha256 from exiftool.org) through `tools/perl.lock`, and run through a
  wrapper that blocks Perl's `socket` and `connect`. Only allowlisted tags are
  kept (file type, camera, software, dates, authorship, rights, description,
  editing history); file-system tags are dropped; GPS and device identifiers
  are withheld unless `include_gps` / `include_serial_numbers` is set; the raw
  output is not stored. Files over `max_file_mb` (50) are refused.
- Image uploads in the dashboard (up to `web.max_upload_mb`, default 20 MB),
  stored by content hash and deleted with the last scan that uses them.
- `LYNX_INSTALL_ONLY` limits `scripts/install-tools.sh` to some sections.

### Changed
- Image entities are keyed by content hash (`sha256:...`) instead of the file
  path, so the same image matches across scans and local paths stay out of
  results.

### Not added
- SpiderFoot: the fresh health check the plan required was not passed (see
  docs/PLAN.md).

## 0.6.0 (2026-12-06) — M6: web dashboard, worker, PostgreSQL

### Added
- Web dashboard (`lynx web`): log in, accept the terms, queue scans, follow
  their status, browse results and an entity graph (Cytoscape.js, vendored and
  pinned by sha256), download JSON, GraphML, HTML and PDF reports, view raw
  tool output, cancel and delete scans, see tool health and (admins) the audit
  log.
- Dashboard accounts (`lynx user add|list|disable|enable|passwd`): scrypt
  password hashes, lockout after repeated failures, server-side sessions,
  analyst and admin roles. A first admin can be created from
  `LYNX_SECRET_ADMIN_PASSWORD`.
- Scan queue and worker (`lynx worker`, or `lynx web --worker`): jobs claimed
  with `FOR UPDATE SKIP LOCKED`, consent and scope re-checked at run time,
  heartbeats, cancellation, recovery of jobs whose worker died, scheduled
  retention purges, graceful shutdown. New scan status `cancelled`.
- Depth-1 follow-up scans for in-scope infrastructure (`lynx scan --pivot`,
  dashboard checkbox), limited to the parent's scope and `pivot.max_children`.
- PostgreSQL support (psycopg); migrations run under an advisory lock.
- Docker Compose runs PostgreSQL, the dashboard and a worker
  (`docker compose up -d`); passwords come from `.env`.
- Browser smoke test (Playwright, `pytest -m browser`) and a CI job that runs
  the suite on PostgreSQL 17 and the browser test.

### Fixed
- Concurrent writers could break the audit log: two processes appending at
  once read the same last hash and one failed. Appends are now serialized.

### Database
- Migrations `0004` (audit append lock), `0005` (job queue, follow-up scan
  parent), `0006` (dashboard users and sessions).

### Not verified
- TLS termination, reverse-proxy deployments and multi-host setups were not
  tested; the Compose stack was tested on one host.

## 0.5.0 (2026-12-05) — M5: optional API tools

### Added
- Shodan (IP hosts with `minify`, so no raw banners; domains with
  `domain_lookup: true`), Censys Platform v3 (IP hosts), VirusTotal v3 (domain,
  IP and URL lookups; never submits), and TinEye (image search; off by default
  because it uploads the image).
- Keys only from `LYNX_SECRET_*`; tools without a key report `not_configured`,
  are left out of scans and do not degrade them.
- Daily request budgets per API tool (`daily_request_limit`, stored in the new
  `api_usage` table), default per-host rates (VirusTotal 4/minute), and
  `Retry-After` handling.
- Stored API responses are reduced: no banners, certificates, WHOIS text,
  coordinates or per-engine results; TinEye matches on sensitive platforms are
  withheld.

### Changed
- `lynx tools` aligns its columns and lists only the seed types each tool runs
  on with the current options.

### Database
- Migration `0003`: `api_usage` table.

### Not verified
- No API keys were available: the four adapters are tested against mocked
  responses shaped after the vendors' official clients only.

## 0.4.0 (2026-12-05) — M4: domain and IP seeds

### Added
- Amass adapter (v5.1.3, Apache-2.0): passive `enum -rigid`; results read from
  its asset database (its `subs` command printed only the apex); session log and
  a JSON export kept as evidence.
- theHarvester adapter (commit 6879577, GPL-2.0-only, own Python 3.14 runtime):
  a hardcoded allowlist of passive, keyless sources that return only
  infrastructure data; any other configured source refuses the run; results
  parsed from JSONL with per-source provenance; proxy support via its own
  `proxies.yaml`.
- `dnsrecords` adapter: A/AAAA/NS/MX/CAA/SOA/TXT and DMARC for the seed domain,
  PTR for IPs.
- `rdap` adapter: registrar, dates, status, DNSSEC and network blocks via IANA's
  bootstrap; contact cards dropped before storage.
- Entity types `asn`, `netblock`; relationships such as `has_subdomain`,
  `resolves_to`, `uses_nameserver`, `mail_handled_by`, `in_netblock`,
  `registered_with`; adapters can declare typed relations.
- Installer: prebuilt binaries pinned by sha256 per architecture
  (`tools/binaries.lock`) and per-tool Python versions (`tools/<name>.python`).

### Fixed
- Tool processes that daemonize could outlive a run: Amass's engine moved to its
  own process group and kept port 4000. The sandbox now marks every run's
  environment and stops all marked processes when the run ends.
- A finished tool whose background child kept stdout open no longer looks like a
  timeout. On Python 3.14, asyncio's `Process.wait()` only returns once all pipes
  are closed; the sandbox now detects the tool's exit with a Linux pidfd instead.
- CI also runs on Python 3.14; the suite passes on 3.12, 3.13 and 3.14.

## 0.3.0 (2026-12-05) — M3: email and phone seeds, WhatsMyName

### Added
- Holehe adapter for email seeds, pinned to commit 14da70f (2024-09-10): always
  `--no-password-recovery`; results parsed from its text output (its CSV export
  crashes); its self-update attempt is blocked by a `pip` shim and reported;
  recovery emails, phone numbers and names it prints are discarded.
- `phoneinfo` adapter for phone seeds: offline region, line type, original
  carrier and time zones from libphonenumber.
- WhatsMyName adapter: Lynx Gaze's own GET-only checker over the archived
  dataset (pinned by commit and sha256 in `tools/data.lock`), using the per-host
  rate limiter. Off by default.
- Special-category data policy (`lynxgaze.guardrails.sensitive`): adult,
  dating, health, religious and political platforms are excluded at the source
  where possible and filtered from findings and stored raw output everywhere.
  `withheld_platforms` adds more.
- `registered_on` relationship (email -> account); `lynx forget` erases email
  accounts too.
- Installer support for commit-pinned tools (`tools/<name>.src`) and verified
  data files (`tools/data.lock`).

### Changed
- Maigret runs with `--exclude-tags` for sensitive categories; Sherlock rows on
  withheld platforms (e.g. 7Cups) are dropped before storage.

### Fixed
- A config file that listed only some adapters dropped the built-in defaults of
  the others, which would have enabled WhatsMyName. Adapter settings are now
  merged over the defaults.

## 0.2.0 (2026-12-05) — M2: reliability, retention and PDF

### Added
- Retries with exponential backoff and jitter for transient tool failures
  (`adapters.<name>.retries`, `retry_backoff_seconds`).
- Circuit breaker per tool, stored in the database (`circuit_breaker.*`);
  `lynx tools --reset-breaker`.
- Per-tool concurrency limit across scans (`max_concurrent_runs`).
- Per-host token-bucket rate limiter for HTTP adapters (`rate_limit.*`), not yet
  used by a built-in adapter.
- Retention enforcement: `lynx purge`, automatic purge before each scan
  (`retention_auto_purge`), orphan-file sweep.
- `lynx forget VALUE` for erasure requests.
- `lynx doctor` installation checks.
- PDF reports (WeasyPrint), rendered with all external resource fetching disabled.
- SQLite `secure_delete` and WAL checkpoint after deletions.

### Changed
- Audit events keep personal data (seed, purpose, export paths) in a separate
  field covered by a salted digest, so it can be erased when the scan expires
  without breaking the hash chain. **Events written by 0.1.0 keep the seed in
  plain text in `target`/`details` and cannot be erased this way.**
- A Sherlock run with at least 80% inconclusive checks (network or proxy
  trouble) is reported as `partial` instead of `ok`.
- Default report formats now include `pdf`; if PDF support is missing, the other
  formats are still written with a warning.

### Database
- Migration `0002`: `adapter_state` table; audit columns `subject_ref`,
  `sensitive`, `sensitive_salt`, `sensitive_digest`, `redacted_at`.

## 0.1.0 (2026-12-05) — M0 + M1

- Core engine, guardrails (terms, purpose, scope, hash-chained audit log),
  Sherlock and Maigret adapters, JSON/GraphML/HTML reports, Docker image.
- Sherlock "Available" results that came with a blocking HTTP status are treated
  as inconclusive, not as absence.
