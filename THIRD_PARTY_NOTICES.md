# Third-party notices

Lynx Gaze (Apache-2.0) runs the tools below as **separate programs**. They are not
part of Lynx Gaze's source code, are never imported or linked by it, and keep
their own licences. The Docker image installs them from their upstream sources
at the versions pinned, with hashes, in `tools/<name>.txt`.

| Tool | Version | Licence | Source |
|---|---|---|---|
| Sherlock (`sherlock-project`) | 0.16.2 | MIT | https://github.com/sherlock-project/sherlock |
| Maigret | 0.6.7 | MIT | https://github.com/soxoj/maigret |
| Holehe | 1.61 at commit `14da70f588538936b20d238783c5e28a0772a2b3` | **GPL-3.0** | https://github.com/megadose/holehe (exact source: that commit) |

| OWASP Amass | 5.1.3 (release binary, sha256 in `tools/binaries.lock`) | Apache-2.0 | https://github.com/owasp-amass/amass |
| theHarvester | 5.0.0 at commit `68795778ae45529921457023e94c5cc3238abfdf` | **GPL-2.0-only** | https://github.com/laramies/theHarvester (exact source: that commit) |
| ExifTool (Image::ExifTool) | 13.65 (release tarball, sha256 in `tools/perl.lock`) | Same terms as Perl: Artistic License or GPL-1.0-or-later | https://exiftool.org (exact source: that tarball) |

theHarvester runs in its own virtualenv on a uv-managed CPython 3.14
(python-build-standalone, PSF-2.0 and bundled licences), installed under
`/opt/lynx-tools/python`. Lynx Gaze never imports theHarvester. As with Holehe,
an image that contains it must be distributed with its licence and
corresponding source (the commit above) or a written offer for it. The Amass
licence is installed at `/opt/lynx-tools/licenses/amass/LICENSE`.

Holehe runs in its own virtualenv, together with `requests` (Apache-2.0), which
its 2024 Facebook module imports without declaring it. Lynx Gaze never imports
Holehe. An image containing Holehe must be distributed with Holehe's licence
and its corresponding source (the commit above) or a written offer for it.

ExifTool is unpacked under `/opt/lynx-tools/perl` and run by Perl as a
separate program; its README with the licence statement is installed at
`/opt/lynx-tools/licenses/exiftool/README`. Lynx Gaze's own `LynxNoNet.pm`,
loaded before it to block network access, is Apache-2.0.

## External services

Shodan, Censys, VirusTotal and TinEye are commercial services used through
their public HTTP APIs with your own keys, under their terms of service. No
code from their client libraries is included; the endpoints and request formats
were taken from shodan-python (MIT), censys-sdk-python (MIT), vt-py (Apache-2.0)
and pytineye (MIT) and reimplemented with httpx.

## Data

| Data | Version | Licence | Source |
|---|---|---|---|
| WhatsMyName `wmn-data.json` | commit `abcb19d` (2026-11-09), sha256 `a8b8385b…` | CC BY-SA 4.0, © Micah Hoffman and contributors | https://github.com/WebBreacher/WhatsMyName |

The dataset is downloaded unmodified at install time and is not part of Lynx
Gaze's source. `tests/fixtures/whatsmyname/wmn-excerpt.json` is an excerpt under
the same CC BY-SA 4.0 licence.

## Obligations when distributing images

When a Lynx Gaze image that contains GPL-licensed programs is distributed, the
distributor must provide those programs' licence texts and their corresponding
source code (or a valid written offer for it). The image build keeps each tool's
installed package metadata, including its licence file, under
`/opt/lynx-tools/venvs`.

## PDF rendering

PDF reports use WeasyPrint (BSD-3-Clause) as a Python dependency. Its dependency
`pyphen` is offered under GPL-2.0-or-later OR LGPL-2.1-or-later OR MPL-1.1;
Lynx Gaze uses it unmodified under the MPL-1.1/LGPL option. The Docker image
also installs the Debian packages `libpango-1.0-0`, `libpangoft2-1.0-0` (LGPL),
`libharfbuzz-subset0` (MIT) and `fonts-dejavu-core` (Bitstream Vera-style
licence); their licence files are in `/usr/share/doc/<package>/copyright` in
the image.

## Dashboard

The dashboard ships Cytoscape.js 3.35.0 (MIT, © The Cytoscape Consortium)
unmodified in `src/lynxgaze/web/static/vendor/` with its licence file; the
tarball's integrity was checked against the npm registry and the file is
pinned by sha256 in `vendor.lock.json`. It is served from the dashboard itself,
never from a CDN.

FastAPI (MIT), Starlette (BSD-3-Clause), Uvicorn (BSD-3-Clause) and
python-multipart (Apache-2.0) serve the dashboard. FastAPI depends on
`opentelemetry-api` (Apache-2.0); without an OpenTelemetry SDK, which Lynx Gaze
does not install, it records and sends nothing.

## PostgreSQL

`psycopg` and `psycopg-binary` 3.3.9 (LGPL-3.0-only) connect to PostgreSQL.
They are used unmodified, as libraries imported at run time, and can be
replaced by any compatible psycopg build (`pip install` another version into
the virtualenv), as the LGPL requires. Source: https://github.com/psycopg/psycopg.
The binary wheel bundles libpq (PostgreSQL Licence), OpenSSL (Apache-2.0),
MIT Kerberos, OpenLDAP and their dependencies; their licence texts are in the
wheel (`psycopg_binary.libs`) and at https://www.psycopg.org/psycopg3/docs/.

Docker Compose runs the official `postgres:17-alpine` image (PostgreSQL
Licence), pinned by digest. Playwright (Apache-2.0) and Chromium are used only
by the test suite, never shipped.

## Python dependencies

Lynx Gaze's own Python dependencies are listed with exact versions in
`pyproject.toml` and `uv.lock`. Checked on 2026-12-05 from installed package
metadata: all runtime dependencies are MIT, BSD, Apache-2.0, ISC, PSF-2.0 or
Unlicense, except `certifi` (MPL-2.0, a file-level licence; used unmodified, which
is compatible with Apache-2.0) and `psycopg`/`psycopg-binary` (LGPL-3.0-only;
see above). Re-checked on 2026-12-06 for the dashboard and PostgreSQL
dependencies. `tests/unit/test_license_boundary.py` fails if a
known GPL tool becomes a dependency.
