# Security assessment, December 2026 (0.7.0 → 0.7.1)

An assessment of the whole project after milestone M7: the Python code, the web
dashboard, the worker, the pinned tools, the Docker image and the git history.
It used standard tooling and manual review; no AI pentesting agent was used.
Every finding below was fixed in 0.7.1, or is listed with the reason it was not.

## Method

| Area | How | Version |
|---|---|---|
| Known vulnerabilities in dependencies | `pip-audit` over `uv.lock` (runtime and dev) and every `tools/<name>.txt` lock | pip-audit 2.10.1 |
| Static analysis | Bandit over `src/` (ruff's `S` rules already run in CI) | Bandit 1.9.4 |
| Secrets in the git history | gitleaks over all commits | gitleaks 8.30.1 |
| Container image | Trivy over the built `lynxgaze` image: Debian packages, Python packages in every virtualenv, the Amass Go binary | Trivy 0.77.0 |
| Dynamic testing | OWASP ZAP full active scan (`zap-full-scan.py`, alpha rules on), logged in as an analyst, against a local dashboard whose tools are in-process fakes returning hostile output (no real OSINT traffic) | ZAP stable, 2026-12 |
| Manual attacks | Scripts against the same instance: access control between users, stored XSS through every user input, open redirects, session handling, error pages, oversized bodies, login timing | — |
| Manual review | Sandbox and argument handling, seed classification (fuzzed for slow regular expressions), outbound HTTP clients, file handling (uploads, artifacts, retention), CLI output, data directory, Compose and Dockerfile | — |

ZAP's spider found 43 URLs; the analyst's session stayed valid for the whole
scan. Logout, password change and scan deletion were excluded so the scan could
not end its own session.

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | Medium | **SSRF through RDAP redirects.** The RDAP client followed any redirect a registry server sent, so a hostile or compromised server could make the worker request internal addresses (the database, the dashboard, a cloud metadata service). | Fixed (`635aaa8`): redirects are followed one at a time, at most five, only to https on public addresses; names are resolved and every address must be public. Tests cover metadata, loopback, IPv4-mapped IPv6, compose service names and loops. |
| 2 | Medium | **Data directory readable by other local users.** Outside Docker the data directory (database, raw tool output, uploads) was created with default permissions. | Fixed (`4cde848`): created with mode 700; `lynx doctor` warns when an existing one is open to others. The Docker image's `/data` volume was mode 755 too (found by that doctor check): fixed in `0981eb8`. |
| 3 | Medium | **Debian packages with published fixes** newer than the pinned base image (PAM CVE-2025-6020 and CVE-2024-22365, zlib, zstd), and vulnerable copies of msgpack, urllib3 and setuptools vendored inside pip in both Python installations. | Fixed (`a7101b1`): the image applies Debian security updates at build time and pip is removed (nothing runs it). |
| 4 | Low | **soupsieve 2.10** in Maigret's lock: CVE-2026-126190, -126191, -126193 (slow matching on nested HTML; ReDoS and recursion on crafted selectors). Maigret writes its own selectors, so mainly the first applied, bounded by the sandbox's timeout. | Fixed (`f125331`): overridden to 4.1.4, as Maigret's main branch already allows; Maigret checked live. |
| 5 | Low | **Password spraying.** Lockout was per account only; one address could try a few passwords on every account. | Fixed (`8e35cdf`): 20 failed logins per address per 15 minutes. |
| 6 | Low | **Unbounded form bodies.** The 21 MB upload limit applied to every form; a 3 MB login body was read and parsed before being refused. | Fixed (`8e35cdf`): 64 KiB for every form except the scan form. |
| 7 | Low | **Terminal escape injection.** Tool output (errors, version strings) reached the CLI unfiltered; a hostile site's answer echoed by a tool could set the clipboard (OSC 52), clear the screen or reorder text. | Fixed (`4cde848`): CLI output shows control and bidi characters as escapes. |
| 8 | Low | **Crash on overlong path-like seeds.** A 512-character seed with a dot made classification call `stat()`, which raised "File name too long": a traceback in the CLI, a server error in the dashboard. | Fixed (`595b98a`). |
| 9 | Low | **Server file-existence oracle.** Typed seeds in the dashboard were classified with the local-file check, so the error differed when an image existed at a server path. | Fixed (`595b98a`): the dashboard classifies without looking at local files. |
| 10 | Low | **CSP directives without fallback** (ZAP 10055) on the sandboxed HTML report and raw output: `frame-ancestors`, `form-action`, `base-uri`. | Fixed (`8e35cdf`). |
| 11 | Info | Control characters in the post-login `next` value were percent-encoded by Starlette, so not exploitable. | Hardened (`8e35cdf`): refused outright. |

## Results without a finding

* ZAP: 113 rules passed, including SQL injection, reflected and stored XSS,
  SSTI, path traversal, command injection, XXE, CSRF, cookie flags, cache
  control and clickjacking. Remaining informational notes: comments in the
  vendored Cytoscape.js, and the report's deliberate `style-src 'unsafe-inline'`
  (see below).
* Access control: another analyst's scans, status, graph, reports, raw output,
  cancel and delete all answered 404 (18 attempts); the audit log is admin only.
* Stored XSS: HTML in purposes, seeds and tool output was escaped on the
  admin's pages; only http(s) URLs became links.
* Open redirects: `//host`, `/\host`, `/%5Chost`, a tab, an absolute URL and
  a CRLF payload all stayed on-site.
* Sessions: a logged-out or forged token is refused; tokens are random, stored
  hashed, HttpOnly and SameSite=Strict.
* Errors: 404, 405, path traversal under `/static` and malformed multipart
  bodies answered without stack traces, with the security headers set.
* Login timing: unknown and known usernames took the same time (91 ms and
  85 ms median).
* Classifier: adversarial 512-character inputs take at most 23 ms.
* Bandit: three low-severity false positives (string constants named like
  passwords). gitleaks: five matches, all synthetic test keys or public tokens
  that Maigret ships in its site database, which appear in a recorded report;
  allowed by name in `.gitleaks.toml` after a planted token was confirmed to
  still be caught in the same files.

## Accepted and upstream issues

* **Debian packages without a fix.** After the update, Trivy still lists
  Debian 12 packages for which Debian has published no fix (3 critical, 36
  high). The critical ones: SQLite CVE-2025-7458 (needs attacker-written SQL;
  Lynx Gaze's SQL comes from SQLAlchemy), zlib CVE-2023-45853 (in minizip,
  which Debian's zlib1g does not ship) and GLib CVE-2026-58016 (GLib is loaded
  by Pango for PDF reports). Rebuilding the image picks up fixes as Debian
  publishes them. A Debian 13 base was compared and is not clearly better (no
  critical, but 59 high).
* **Amass 5.1.3** is built with golang.org/x/net 0.61.0 (CVE-2026-78661, high;
  CVE-2026-97045), Go 1.27.3 (CVE-2026-97054) and an x/crypto advisory. 5.1.3
  is the newest release; it runs passively in the sandbox. Update when Amass
  ships a new release.
* **Tools follow redirects themselves.** Sherlock, Maigret and Holehe make their
  own requests and follow redirects, so a hostile site could point them at the
  worker's network. Their output is reduced to presence and profile fields, not
  page bodies. On cloud hosts, block 169.254.169.254 for the worker container
  (or require IMDSv2) and keep the database off networks the worker does not
  need.
* **Account lockout can be triggered by others**: anyone who knows a username
  can lock that account for 15 minutes. This is the usual trade-off; the new
  per-address throttle limits how many accounts one address can lock.
* **The login throttle is per process** and resets on restart.
* **The HTML report allows inline styles** (`style-src 'unsafe-inline'`): it is
  a standalone file that must render without the dashboard. It is served in a
  CSP sandbox with no script, and all its text is escaped.

## Not tested

TLS termination and reverse-proxy deployments, multi-host setups, the Docker
image on arm64, and denial of service beyond the body-size and timing checks.

## Re-running

The CI job `security` repeats the dependency audit, the secret scan and Bandit
on every push. The image scan, ZAP and the manual probes are not automated;
the commands are:

```bash
uvx pip-audit==2.10.1 -r tools/maigret.txt --disable-pip --no-deps
docker save lynxgaze:<version> -o image.tar
docker run --rm -v "$PWD:/work" aquasec/trivy image --input /work/image.tar --scanners vuln
docker run --rm --network host -v "$PWD/zap:/zap/wrk" ghcr.io/zaproxy/zaproxy:stable \
  zap-full-scan.py -t http://127.0.0.1:8899/ -a -r zap.html
```
