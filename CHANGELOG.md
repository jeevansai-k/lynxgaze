# Changelog

All notable changes. Versions follow semantic versioning; before 1.0, minor
versions may change the database schema (migrations run automatically).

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
