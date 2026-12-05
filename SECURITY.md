# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's "Report a vulnerability"
(security advisories) on this repository rather than in a public issue. Include
steps to reproduce and the version or commit you tested.

## Threat model (summary)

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
| Tampering with history | Hash-chained audit log (`lynx audit verify`) |
| A tool leaving processes behind | Each run's environment carries a unique marker; when the tool exits, its process group and every process still carrying the marker are stopped (Amass's engine daemonizes and would otherwise keep running and listening on 127.0.0.1:4000) |
| A tool updating itself | Tools run with a `pip` shim first on their PATH that refuses installs (Holehe tries to `pip install --upgrade` itself when PyPI has a newer release); the attempt is reported as a failure |
| Supply chain | Python dependencies are pinned in `uv.lock`; each tool and all of its dependencies are pinned with hashes in `tools/<name>.txt`; upstream self-update features are disabled; base images are pinned by digest |

Known gaps are listed in the README under "Known limitations".
