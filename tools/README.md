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

## Tools pinned to a git commit

When a tool's fixes never reached PyPI, `tools/<name>.in` names the tool as
`git+https://...@<full commit hash>`, `tools/<name>.txt` holds its dependencies
with hashes (the git line removed), and `tools/<name>.src` holds the git URL.
The installer installs the hashed dependencies first, then the commit with
`--no-deps`. Holehe is pinned this way.

## Data files

`tools/data.lock` lists data files (name, sha256, URL). The installer downloads
each into `<PREFIX>/data` and refuses a file whose sha256 differs.
