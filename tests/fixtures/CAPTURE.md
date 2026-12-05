# Recorded tool output

These files are real, unmodified output from the pinned tool versions, used to
test the parsers offline. The username is an organization's public handle.

| File | Tool | Captured | Command |
|---|---|---|---|
| `sherlock/mozilla-0.16.2.csv` | Sherlock 0.16.2 | 2026-12-05 | `sherlock mozilla --local --csv --print-all --no-color --timeout 15 --folderoutput out` |
| `maigret/report_mozilla_simple-0.6.7.json` | Maigret 0.6.7 | 2026-12-05 | `maigret mozilla --json simple --folderoutput out --no-recursion --no-autoupdate --no-progressbar --no-color --top-sites 100 --timeout 15 --retries 1` |

Websites change, so a live run today will differ. When a tool version is
upgraded, capture new files under the new version's name and keep the old ones.
