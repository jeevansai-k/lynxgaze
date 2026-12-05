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
