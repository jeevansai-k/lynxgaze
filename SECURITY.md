# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's "Report a vulnerability"
(security advisories) on this repository rather than in a public issue. Include
steps to reproduce and the version or commit you tested.

## Threat model (summary)

The latest assessment, its method and its findings are in
[docs/security-assessment-2026-12.md](docs/security-assessment-2026-12.md). CI
re-runs the dependency audit, the secret scan and Bandit on every push.

Lynx Gaze runs third-party tools against untrusted websites and stores what they
return. The main threats and controls:

| Threat | Control |
|---|---|
| Argument injection through a seed | Seeds are validated, never passed through a shell, and placed after `--` |
| A compromised or misbehaving tool | Each tool runs in its own process group with a cleared environment, a private temporary home, resource limits (`prlimit`), an output cap and a hard timeout. In Docker the container runs as a non-root user without extra capabilities |
| Hostile content in tool output | Raw output is stored as bytes and shown as text; HTML reports are rendered with autoescaping and a strict Content-Security-Policy; only http(s) URLs become links; the PDF renderer is not allowed to fetch any external resource |
| Deleted data lingering on disk | SQLite runs with `secure_delete` and the write-ahead log is checkpointed after purges and erasures |
| Secret leakage | Secrets come only from `LYNX_SECRET_*` environment variables, are never written to config, and are redacted from logs and stored command lines |
| API keys in URLs | Shodan takes its key as a URL parameter; keys never enter stored responses, and errors pass through secret redaction (tested with a failing request whose message contains the URL) |
| Runaway API costs | Per-tool daily request budgets in the database and per-host rate limits |
| Tampering with history | Hash-chained audit log (`lynx audit verify`); appends from concurrent processes are serialized by a lock row, so the chain cannot fork |
| Hostile content in the dashboard | Jinja2 autoescaping on every template; Content-Security-Policy `script-src 'self'; style-src 'self'` with no inline code or `eval` (checked in a real browser by the smoke test); raw output served as `text/plain` in a CSP sandbox; HTML reports in a CSP sandbox; only http(s) URLs become links; no `\|safe` in templates (tested) |
| Cross-site request forgery | Per-session CSRF token on every form; posts whose `Origin` is another site (or `null`) are refused; cookies are `SameSite=Strict` |
| Session theft | Random 256-bit session tokens in HttpOnly cookies; the database stores only their SHA-256; sessions expire and end on password change or account disable; `Secure` cookies over HTTPS (`web.secure_cookies`) |
| Password guessing | scrypt hashes; an account is locked after `web.login_max_failures` wrong passwords; one client address may fail 20 logins per 15 minutes across all accounts (per process); unknown users take as long to reject and are not logged |
| Seeing other users' data | Analysts see only their own scans; other scans answer 404. Admins see every scan and the audit log |
| Server-side file access through the dashboard | Typed paths are refused; images come only as uploads, which must start with a supported image signature and are stored under their sha256, never the client's file name |
| Malicious image files | The latest ExifTool (13.65), pinned by sha256, runs in the sandbox (process limits, timeout, output cap) with Perl's `socket`/`connect` disabled; files over `max_file_mb` are refused before it runs; uploads over `web.max_upload_mb` are refused before the request body is read |
| Exposure of the stack | Compose publishes the dashboard on 127.0.0.1 only and does not publish PostgreSQL; there is no built-in TLS, so remote access needs a TLS reverse proxy |
| Server-side request forgery | Lynx Gaze's own HTTP clients either never follow redirects (API tools, WhatsMyName) or follow them only to https on public addresses, checked hop by hop after DNS resolution (RDAP). The external tools follow redirects themselves: on cloud hosts, block the metadata address for the worker |
| Oversized requests | Every form except the scan form is limited to 64 KiB; the scan form to `web.max_upload_mb` plus 1 MB; both are refused before the body is read |
| Terminal escape sequences in tool output | CLI output shows control characters and bidirectional overrides as escapes |
| Other local users reading personal data | The data directory is created with mode 700; `lynx doctor` warns otherwise |
| A tool leaving processes behind | Each run's environment carries a unique marker; when the tool exits, its process group and every process still carrying the marker are stopped (Amass's engine daemonizes and would otherwise keep running and listening on 127.0.0.1:4000) |
| A tool updating itself | Tools run with a `pip` shim first on their PATH that refuses installs (Holehe tries to `pip install --upgrade` itself when PyPI has a newer release); the attempt is reported as a failure |
| Supply chain | Python dependencies are pinned in `uv.lock`; each tool and all of its dependencies are pinned with hashes in `tools/<name>.txt`; upstream self-update features are disabled; base images are pinned by digest |

Known gaps are listed in the README under "Known limitations".
