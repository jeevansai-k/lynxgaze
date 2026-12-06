<p align="center">
  <img src="site/assets/og.png" alt="Lynx Gaze: every public trace, one accountable view" width="880">
</p>

<p align="center">
  <b>One seed in. Every open-source intelligence tool that understands it.<br>
  One scored graph out, and a tamper-evident record of why you looked.</b>
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: Apache-2.0" src="https://img.shields.io/badge/licence-Apache--2.0-1d1d1f"></a>
  <img alt="Python 3.12 to 3.14" src="https://img.shields.io/badge/python-3.12%20%7C%203.13%20%7C%203.14-1d1d1f">
  <img alt="Version 0.7.1" src="https://img.shields.io/badge/version-0.7.1-f0a830">
  <img alt="Self-hosted" src="https://img.shields.io/badge/self--hosted-your%20data%20stays%20home-1f7a43">
</p>

<p align="center">
  <a href="https://jeevansai-k.github.io/lynxgaze/">Website</a> ·
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-installation">Installation</a> ·
  <a href="#-using-lynx-gaze">Usage</a> ·
  <a href="#-the-lynxs-oath">Guardrails</a> ·
  <a href="ETHICS.md">Ethics</a> ·
  <a href="SECURITY.md">Security</a>
</p>

---

## 🐾 What it is

A lynx sees in the dark, but it does not hunt everything it sees.

**Lynx Gaze** is an open-source OSINT workspace you run on your own machine. Give
it one *seed*: a username, an email address, a phone number, a domain, an IP
address, a URL or an image. It works out what the seed is, runs every relevant
open-source tool at the same time, each in its own sandbox, and merges what they
find into one entity graph with a score for how much the tools agree. Every scan
starts with a stated purpose and a legal basis, and lands in a hash-chained audit
log.

Use it from the **command line**, or from a **web dashboard** with logins, a scan
queue and an interactive graph.

```text
$ lynx scan mozilla -p "Brand presence check for our organisation" -l own_assets
scan dff58d7b159645a2aa656933e3681870: completed
  maigret    ok          48 findings
  sherlock   ok         461 findings
results: contested: 1, corroborated: 26, unverified: 138
reports:
  ~/lynxgaze/data/reports/dff58d7b…/lynxgaze-dff58d7b….json
  ~/lynxgaze/data/reports/dff58d7b…/lynxgaze-dff58d7b….graphml
  ~/lynxgaze/data/reports/dff58d7b…/lynxgaze-dff58d7b….html
  ~/lynxgaze/data/reports/dff58d7b…/lynxgaze-dff58d7b….pdf
$ lynx audit verify
audit chain OK (4 events, personal data erased from 0 by retention)
```

<sub>A real transcript, run against output recorded from real Sherlock and Maigret runs on the public handle <code>mozilla</code> (the project's test fixtures).</sub>

<p align="center">
  <img src="site/assets/dashboard-scan.webp" alt="The dashboard after a scan: purpose, legal basis, operator and retention date, both tools finished, and a ring-shaped graph of the accounts they found around the seed" width="880">
</p>

## 🧭 Contents

- [Quick start](#-quick-start)
- [What each seed runs](#-what-each-seed-runs)
- [Installation](#-installation)
- [Using Lynx Gaze](#-using-lynx-gaze)
- [Reading the results](#-reading-the-results)
- [The lynx's oath](#-the-lynxs-oath)
- [How it works](#-how-it-works)
- [Configuration](#-configuration)
- [Development](#-development)
- [Known limitations](#-known-limitations)
- [Credits and licence](#-credits-and-licence)

## ⚡ Quick start

You need Docker with Compose. Three commands start PostgreSQL, the dashboard and
a scan worker:

```bash
git clone https://github.com/jeevansai-k/lynxgaze.git && cd lynxgaze
cp .env.example .env          # set LYNX_DB_PASSWORD and LYNX_SECRET_ADMIN_PASSWORD
docker compose up -d --build
```

Open **<http://127.0.0.1:8000>**, sign in as `admin` with the password from
`.env`, accept the terms, and queue your first scan.

## 🔎 What each seed runs

| Seed | Tools | Good to know |
|---|---|---|
| 👤 **Username** | Sherlock, Maigret, WhatsMyName *(off by default)* | WhatsMyName's dataset was archived on 2026-11-09 and is frozen |
| ✉️ **Email** | Holehe | Always `--no-password-recovery`; its positives are weak evidence |
| 📞 **Phone** | libphonenumber | Offline numbering-plan facts only; never a reverse lookup |
| 🌐 **Domain** | Amass, theHarvester, DNS records, RDAP *(+ VirusTotal, Shodan with keys)* | Must be in an authorized scope; passive only, discovered hosts are never contacted |
| 🖧 **IP address** | Reverse DNS, RDAP *(+ Shodan, Censys, VirusTotal with keys)* | Must be in an authorized scope (CIDR) |
| 🔗 **URL** | VirusTotal *(with key)* | A lookup only: nothing is ever submitted |
| 🖼️ **Image** | ExifTool *(offline)*, TinEye *(with key, off by default)* | GPS and serial numbers withheld unless enabled; TinEye uploads the image |
| 🪪 **Name** | none | Classified, policy-checked and audited, but runs no tool |

The seed type is detected for you (`lynx classify SEED` shows the decision). Every
tool is pinned by version and hash and runs as its own program.

## 📦 Installation

### Requirements

| | Docker Compose (recommended) | From source |
|---|---|---|
| Operating system | Any that runs Docker (image built for linux/amd64) | Linux |
| Software | Docker Engine with the Compose plugin | Python 3.12+, [uv](https://docs.astral.sh/uv/), `git`, `curl`, `perl` |
| Database | PostgreSQL 17, included | SQLite (built in) or your own PostgreSQL |
| For PDF reports | Included | The Pango library (`apt install libpango-1.0-0 libpangoft2-1.0-0`) |

### Option A: Docker Compose

**1. Get the code.**

```bash
git clone https://github.com/jeevansai-k/lynxgaze.git
cd lynxgaze
```

**2. Set the two passwords.** Copy the template; `.env` is ignored by git.

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(24))"   # a database password
```

Put that value in `LYNX_DB_PASSWORD`, and a password of 12 characters or more for
the first dashboard admin in `LYNX_SECRET_ADMIN_PASSWORD`.

**3. Start everything.**

```bash
docker compose up -d --build
docker compose ps             # db and web report "healthy" after a minute
```

**4. Sign in** at <http://127.0.0.1:8000> as `admin`. Change the password under
your user name, then remove `LYNX_SECRET_ADMIN_PASSWORD` from `.env`.

**5. Add your team.**

```bash
docker compose run --rm lynx user add priya --role analyst
docker compose run --rm lynx user list
```

The dashboard listens on `127.0.0.1` only and PostgreSQL is not published. Every
container runs as a non-root user with a read-only filesystem and no Linux
capabilities. Behind a TLS-intercepting proxy, build with
`docker build --secret id=extra_ca,src=/path/to/proxy-ca.crt .`.

### Option B: From source

```bash
git clone https://github.com/jeevansai-k/lynxgaze.git && cd lynxgaze
uv sync                                        # Lynx Gaze and its pinned dependencies
scripts/install-tools.sh /opt/lynx-tools       # every tool in its own virtualenv (needs write access)
uv run lynx init                               # read and accept the terms (once)
```

`install-tools.sh` checks every download against a pinned hash. To install the
tools elsewhere, pass another prefix and set `sandbox.tools_bin_dirs` (or
`LYNX_SANDBOX__TOOLS_BIN_DIRS='["<prefix>/bin"]'`).

### Check the installation

```bash
uv run lynx doctor            # or: docker compose run --rm lynx doctor
```

`lynx doctor` checks the configuration, the data directory and its permissions,
the database schema, the audit chain, the sandbox, every tool's version and PDF
support, and says how to fix anything that fails.

### Optional API keys

Shodan, Censys, VirusTotal and TinEye run only when their key is set, and only
from the environment, never from a file Lynx Gaze reads:

```bash
export LYNX_SECRET_SHODAN_API_KEY=...       # IP hosts; domains with domain_lookup: true
export LYNX_SECRET_CENSYS_API_TOKEN=...     # Censys Platform personal access token
export LYNX_SECRET_VIRUSTOTAL_API_KEY=...
export LYNX_SECRET_TINEYE_API_KEY=...       # also set adapters.tineye.enabled: true
```

With Docker Compose, put them in `.env`. Without a key a tool shows as
`not_configured` and is left out quietly. Daily request budgets (Shodan 100,
Censys 100, VirusTotal 450, TinEye 25) and VirusTotal's 4-per-minute limit keep a
scan from running up a bill.

### Upgrading and removing

```bash
git pull && docker compose up -d --build     # database migrations run on start
docker compose down -v                       # removes the containers AND every scan, report and log
```

## 🛠️ Using Lynx Gaze

### From the command line

```bash
lynx scan mozilla -p "Brand presence check for our org" -l own_assets
lynx scan security@example.com -p "Which services know our shared inbox" -l own_assets
lynx scan example.com -p "External attack surface review" -l authorized_engagement --pivot
lynx scan ./photo.jpg -p "Provenance of a published photo" -l research_journalism
```

| Command | What it does |
|---|---|
| `lynx init [--accept-terms] [--write-config FILE]` | Create the database, accept the terms, or write an example config |
| `lynx classify SEED` | Show the detected seed type and normalized value (offline) |
| `lynx scan SEED -p PURPOSE -l BASIS [--tool T] [--no-cache] [--pivot] [-f json,graphml,html,pdf]` | Run every applicable tool and write the reports; `--pivot` also scans the in-scope hosts found (domain and IP seeds, one level) |
| `lynx scans` · `lynx report SCAN_ID` | List scans · re-export a scan's reports |
| `lynx web [--host H] [--port P] [--worker]` | Serve the dashboard |
| `lynx worker [--concurrency N] [--once]` | Run the scans queued from the dashboard |
| `lynx user add\|list\|disable\|enable\|passwd` | Manage dashboard accounts |
| `lynx tools [--reset-breaker NAME\|all]` | Every tool's seed types, health and circuit-breaker state |
| `lynx doctor [--json]` | Check the whole installation |
| `lynx purge [--dry-run]` | Delete scans whose retention period has ended |
| `lynx forget VALUE [--dry-run] [--yes]` | Erase everything stored about a value (erasure requests) |
| `lynx audit log` · `lynx audit verify` | Show the audit log · check its hash chain |
| `lynx scope list` · `lynx scope check SEED` | Show scopes · test whether a seed is in scope |
| `lynx schema` | Print the JSON Schema of the JSON report |

Legal bases: `own_assets`, `authorized_engagement`, `research_journalism`,
`self_lookup`, `other`.

### From the dashboard

<p align="center">
  <img src="site/assets/dashboard-home.webp" alt="The dashboard home page: the new scan form with seed, image upload, purpose, legal basis and tools on the left, the list of scans on the right" width="820">
</p>

- **Queue a scan** with a seed or an uploaded image, a purpose and a legal basis.
  A worker runs it; the page updates live, and you can cancel it mid-flight.
- **Explore the results**: each tool's status, the result graph (the 300
  highest-scoring entities), every finding, the raw tool output, and JSON,
  GraphML, HTML and PDF downloads.
- **Work as a team**: analysts see their own scans; admins also see every scan,
  the queue and the audit log. Everyone accepts the terms under their own name.

On one machine without Compose, `lynx web --worker` serves the dashboard and runs
scans in the same process.

## 📊 Reading the results

| Status | Meaning |
|---|---|
| `unverified` | One source found it. A lead to check, not a fact. |
| `corroborated` | Two or more tools that work differently agree. |
| `contested` | The tools disagree. |
| `analyst_confirmed` | A person checked it. Lynx Gaze never sets this itself. |

The same handle on two sites is never presented as the same person. Scores and
their (uncalibrated, documented) weights are explained in
[docs/scoring.md](docs/scoring.md).

Each scan writes to `data/reports/<scan-id>/`:

- **JSON**: every tool run with its version, exact command and the SHA-256 of its
  raw output; entities, findings with a pointer into the raw output, and
  relationships. Schema: [docs/report.schema.json](docs/report.schema.json).
- **GraphML**: the entity graph, for Gephi, yEd, networkx or Maltego.
- **HTML**: a self-contained report without scripts.
- **PDF**: a compact printable summary.

## 🛡️ The lynx's oath

> It sees far. It answers for what it sees.

1. **No purpose, no scan.** Every scan records why, and on what legal basis.
2. **Infrastructure stays in scope.** Domains and IPs must match an
   authorization you configured, which can carry an end date.
3. **Every look is written down.** A hash-chained audit log covers scans,
   downloads and deletions; `lynx audit verify` detects any edit.
4. **Nothing is kept forever.** Results expire after `retention_days` (30 by
   default), and `lynx forget` answers erasure requests. The personal data in old
   audit events is erased while the chain still verifies.
5. **Some places are off limits.** Accounts on adult, dating, health, religious
   and political platforms are never collected, by any tool.
6. **Photos don't give people away.** GPS coordinates and camera serial numbers
   are withheld unless you opt in.
7. **No break-ins.** No breach data, no leaked credentials, no logins, no
   password-reset tricks, no active scanning of targets.
8. **People are never pivoted on.** Follow-up scans are for infrastructure only,
   one level deep, inside the same scope.

> [!IMPORTANT]
> Lynx Gaze was designed with India's DPDP Act 2023, the IT Act and the GDPR in
> mind, but no tool makes a use lawful: the person running it does. Read
> [ETHICS.md](ETHICS.md) before your first scan.

## ⚙️ How it works

```mermaid
flowchart LR
    S([Seed]) --> C[Classify]
    C --> P{Policy<br>consent · purpose · scope}
    P -- refused --> A[(Audit log)]
    P -- allowed --> R[Route to tools]
    R --> T1[Sherlock]
    R --> T2[Maigret]
    R --> T3[Amass]
    R --> T4[…]
    T1 & T2 & T3 & T4 --> N[Normalize · dedupe · score]
    N --> G[Correlate into a graph]
    G --> DB[(SQLite or PostgreSQL<br>+ raw output by SHA-256)]
    G --> REP[JSON · GraphML · HTML · PDF]
    P -. every step .-> A
```

- **Sandboxed tools.** Each tool runs as a separate process: an argument list,
  never a shell; the seed after `--`; a cleared environment with a private home;
  `prlimit` resource limits; an output cap; a hard timeout; and every leftover
  process stopped afterwards.
- **Failure-tolerant.** One broken tool never fails a scan. It ends `completed` or
  `completed_degraded`, and the report says which tool failed and why. Transient
  failures are retried with backoff; a tool that keeps failing is paused by a
  circuit breaker.
- **Repeatable.** The same tool version, seed and options within
  `cache_ttl_hours` reuse the stored result.
- **Queued.** Dashboard scans wait in the database. A worker claims each job once
  (`FOR UPDATE SKIP LOCKED` on PostgreSQL), checks consent and scope again, sends
  heartbeats, and stops a scan when it is cancelled.

```text
lynxgaze/
├── src/lynxgaze/
│   ├── adapters/      one module per tool: Sherlock, Maigret, Amass, ExifTool, …
│   ├── engine/        orchestrator, queue, scoring, correlation, pivots, budgets
│   ├── guardrails/    terms, consent, policy, audit log, sensitive platforms
│   ├── storage/       models, migrations, artifacts, retention, uploads
│   ├── web/           dashboard: FastAPI, templates, static files
│   ├── sandbox.py     how every tool process is run
│   └── cli.py         the `lynx` command
├── tools/             pinned tool versions and hashes
├── site/              the project website (GitHub Pages)
├── tests/             unit, integration and browser tests
└── docs/              plan, scoring, adapters, security assessment
```

Writing a new tool adapter: [docs/adapters.md](docs/adapters.md).

## 🔧 Configuration

`lynx init --write-config lynxgaze.yaml` writes a fully commented example. The
file is found through `--config`, `$LYNX_CONFIG`, `./lynxgaze.yaml` or
`~/.config/lynxgaze/config.yaml`, and every setting can be overridden from the
environment:

```bash
LYNX_RETENTION_DAYS=14
LYNX_ADAPTERS__MAIGRET__OPTIONS__TOP_SITES=100
LYNX_DATABASE_URL=postgresql+psycopg://lynx:<password>@db.internal/lynx
```

Scopes authorize infrastructure seeds:

```yaml
scope:
  enforcement: strict          # permissive allows out-of-scope seeds, flagged
  scopes:
    - name: acme-external-assessment
      authorization_ref: SOW-2026-014
      valid_until: 2027-03-31
      domains: [acme.example]
      cidrs: [203.0.113.0/24]
```

Secrets are never read from the file, only from `LYNX_SECRET_<NAME>` variables.
For remote access to the dashboard, put a TLS reverse proxy in front, set
`web.secure_cookies: always` and list the proxy in `web.trusted_proxies`.

## 🧪 Development

```bash
uv sync
uv run ruff format --check src tests && uv run ruff check src tests && uv run mypy
uv run pytest                 # unit and offline end-to-end tests, no network
uv run pytest -m browser      # dashboard and website in Chromium (Playwright)
uv run pytest -m network      # live runs of the real tools and API keys you set
LYNX_TEST_DATABASE_URL=postgresql+psycopg://user:pw@127.0.0.1/postgres uv run pytest
```

The offline tests drive the real adapters with fake tool binaries that replay
recorded output (`tests/fixtures/`), including crashes, hangs and changed output
formats. CI runs the suite on Python 3.12, 3.13 and 3.14, on PostgreSQL 17, in a
browser, and a security job (pip-audit over every lock, gitleaks, Bandit).

Commits follow [Conventional Commits](https://www.conventionalcommits.org/)
(`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `ci:`), small and focused.
Vulnerabilities: see [SECURITY.md](SECURITY.md) and the latest
[security assessment](docs/security-assessment-2026-12.md).

## 🚧 Known limitations

Honest about what is not done yet:

<details>
<summary><b>Tools and evidence</b></summary>

- The Shodan, Censys, VirusTotal and TinEye adapters were built from the vendors'
  official client libraries and tested against mocked responses only. Live use is
  untested until you add a key (`uv run pytest -m network` then makes one request
  per tool).
- Name seeds run no tools. Image metadata is easy to edit or strip: ExifTool's
  results describe the file, not where, when or by whom a picture was taken.
- Holehe is unmaintained (last commit 2024-09) and reported 11 sites as "used" for
  an address nobody owns; its results stay `unverified` unless another tool
  agrees. It checks PyPI for updates on every run (the update itself is blocked).
- WhatsMyName's detections are frozen; in a live check about 44% of sites gave an
  unexpected response, so it is off by default.
- Maigret reports only found accounts, so a run broken by network trouble cannot
  be told apart from one that found little. Sherlock uses its bundled site list
  and makes one update check to GitHub at start.
- theHarvester's certificate-transparency sources return every name ever issued
  under a domain: thousands for busy domains, most `unverified`.
- Confidence values are documented judgment calls, not calibrated.
- Results depend on the network you scan from: many sites block automated
  requests, which Lynx Gaze reports as inconclusive, never as "not found".
- SpiderFoot is not integrated; it did not pass the health check the plan
  required (see [docs/PLAN.md](docs/PLAN.md)).

</details>

<details>
<summary><b>Platform and operations</b></summary>

- Amass's engine listens on 127.0.0.1:4000, so one Amass run at a time per
  machine; within one process, runs are serialized.
- Tools have normal network access, with no per-tool network namespace. On cloud
  hosts, block the metadata address 169.254.169.254 for the worker.
- The dashboard has no JSON API or API tokens and no two-factor login; failed
  logins are throttled per account and per client address. There is no built-in
  TLS.
- The CLI's operator name is self-declared; dashboard users log in.
- PDF reports of large domain scans are long; use JSON or GraphML for analysis.
- Audit events written by 0.1.0 store the seed in plain text and cannot be erased
  by retention.
- The Docker image (about 1.6 GB) was built and tested on linux/amd64 only. In the
  development sandbox, DNS answers other than A/AAAA were filtered, so those
  record types were verified with mocked answers.

</details>

## 🙏 Credits and licence

Lynx Gaze stands on the work of the people behind
[Sherlock](https://github.com/sherlock-project/sherlock),
[Maigret](https://github.com/soxoj/maigret),
[Holehe](https://github.com/megadose/holehe),
[WhatsMyName](https://github.com/WebBreacher/WhatsMyName),
[OWASP Amass](https://github.com/owasp-amass/amass),
[theHarvester](https://github.com/laramies/theHarvester),
[ExifTool](https://exiftool.org) and
[libphonenumber](https://github.com/google/libphonenumber). Each runs as a separate
program under its own licence: see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Lynx Gaze itself is licensed under **Apache-2.0** ([LICENSE](LICENSE)).

<p align="center"><sub>Built for investigators who keep their receipts.</sub></p>
