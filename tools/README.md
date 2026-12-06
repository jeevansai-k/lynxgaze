# Pinned tools

Each upstream tool is pinned in `<name>.in` and locked, with hashes for every
dependency, in `<name>.txt`. `scripts/install-tools.sh` installs each one into
its own virtualenv; the Docker image does the same.

To upgrade a tool:

```bash
echo "maigret==X.Y.Z" > tools/maigret.in
uv pip compile --universal --generate-hashes --python-version 3.13 --no-header \
  --output-file tools/maigret.txt tools/maigret.in
scripts/install-tools.sh /opt/lynx-tools
uv run pytest -m network          # live check against real sites
```

Then record new fixtures under the new version (see `tests/fixtures/CAPTURE.md`),
re-run the unit tests, and update `THIRD_PARTY_NOTICES.md`.

If `tools/<name>.overrides` exists, add `--override tools/<name>.overrides` to the
compile command. It forces dependency versions over the tool's own constraints,
for example a security fix the tool's latest release does not allow yet; each
line says why and when it can go. Check every lock for known vulnerabilities with
`uvx pip-audit -r tools/<name>.txt --disable-pip --no-deps`.

## Tools pinned to a git commit

When a tool's fixes never reached PyPI, `tools/<name>.in` names the tool as
`git+https://...@<full commit hash>`, `tools/<name>.txt` holds its dependencies
with hashes (the git line removed), and `tools/<name>.src` holds the git URL.
The installer installs the hashed dependencies first, then the commit with
`--no-deps`. Holehe is pinned this way.

## Data files

`tools/data.lock` lists data files (name, sha256, URL). The installer downloads
each into `<PREFIX>/data` and refuses a file whose sha256 differs.

## Prebuilt binaries

`tools/binaries.lock` lists binaries by name, CPU architecture (`uname -m`),
sha256 (from the project's published checksum file), archive member and URL.
The installer downloads the archive for the current architecture, refuses a
checksum mismatch, and installs the member as `<PREFIX>/bin/<name>`. Amass is
installed this way.

## Per-tool Python versions

If `tools/<name>.python` exists (e.g. `3.14` for theHarvester), the tool's
virtualenv uses that version, installed by uv under `<PREFIX>/python`, so the
Docker image carries it. Lock such a tool with the same version:
`uv pip compile --python-version 3.14 ...`.
