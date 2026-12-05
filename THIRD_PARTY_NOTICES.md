# Third-party notices

Lynx Gaze (Apache-2.0) runs the tools below as **separate programs**. They are not
part of Lynx Gaze's source code, are never imported or linked by it, and keep
their own licences. The Docker image installs them from their upstream sources
at the versions pinned, with hashes, in `tools/<name>.txt`.

| Tool | Version | Licence | Source |
|---|---|---|---|
| Sherlock (`sherlock-project`) | 0.16.2 | MIT | https://github.com/sherlock-project/sherlock |
| Maigret | 0.6.7 | MIT | https://github.com/soxoj/maigret |

Tools added in later milestones (with their licences) will be listed here when
they are added, including GPL-licensed tools such as theHarvester (GPL-2.0-only),
Holehe (GPL-3.0) and ExifTool (Perl Artistic or GPL).

## Obligations when distributing images

When a Lynx Gaze image that contains GPL-licensed programs is distributed, the
distributor must provide those programs' licence texts and their corresponding
source code (or a valid written offer for it). The image build keeps each tool's
installed package metadata, including its licence file, under
`/opt/lynx-tools/venvs`.

## Python dependencies

Lynx Gaze's own Python dependencies are listed with exact versions in
`pyproject.toml` and `uv.lock`. Checked on 2026-12-05 from installed package
metadata: all runtime dependencies are MIT, BSD, Apache-2.0, ISC, PSF-2.0 or
Unlicense, except `certifi` (MPL-2.0, a file-level licence; used unmodified, which
is compatible with Apache-2.0). `tests/unit/test_license_boundary.py` fails if a
known GPL tool becomes a dependency.
