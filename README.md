# Lynx Gaze

Lynx Gaze is an open-source OSINT workspace that runs many open-source tools from
one place, under built-in guardrails (consent, scope, audit log, retention).

**Status: early development (milestone M0).** See [docs/PLAN.md](docs/PLAN.md)
for the verified tool inventory, architecture and milestones, and
[ETHICS.md](ETHICS.md) for what Lynx Gaze will and will not do.

## Quick start (development)

```bash
uv sync
uv run lynx init                      # shows the terms and records your acceptance
uv run lynx classify alice@example.com
uv run lynx audit verify
```

## Licence

Apache-2.0. Third-party tools run as separate programs under their own licences;
see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
