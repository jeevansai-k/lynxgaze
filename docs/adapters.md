# Writing a tool adapter

An adapter connects one upstream tool or data source to Lynx Gaze. It turns the
tool's output into findings and keeps the raw output as evidence. The engine
handles everything else: routing, timeouts, caching, scoring, correlation,
reports and the audit log.

## Rules

1. **Wrap, don't copy.** Run the upstream tool as a separate program (or call its
   public API). Never copy its code into Lynx Gaze.
2. **GPL tools run as separate processes only.** Never `import` a GPL tool.
   `tests/unit/test_license_boundary.py` enforces this.
3. **Never build a shell command.** Pass an argv list to `ctx.sandbox.run`, put
   the seed after `--`, and pass every user value through `ensure_argv_safe`.
4. **Passive and public only.** Do not enable features that bypass bot
   protection, use leaked credentials, trigger password resets, or follow leads
   automatically. If the tool has such flags, make sure they are never passed,
   and add a test that checks it.
5. **Never raise for tool failures.** Return an `AdapterResult` with status
   `failed`, `timeout` or `partial` and an error message. The engine catches
   exceptions anyway, but explicit results give better reports. Set
   `retryable=True` (or `self.failed(..., retryable=True)`) only when a retry
   could succeed, e.g. the tool exited before producing any output. Report
   `partial` when the tool "succeeded" but most of its checks clearly failed.
6. **Keep the evidence.** Store stdout, stderr and any report file with
   `ctx.store(...)`, and set `artifact_sha256` and `artifact_locator` on every
   finding so a reader can find the exact line it came from.
7. **Apply the special-category policy.** Skip withheld platforms at the source
   when the tool allows it, and filter `ctx.policy` from both findings and any
   raw output before calling `ctx.store` (`ctx.store_process_output` already
   filters stdout and stderr line by line). Do not keep recovery contact data.
8. **HTTP adapters use the shared limiter.** Call `await ctx.rate_limiter.acquire(url)`
   before every request and `ctx.rate_limiter.pause(url, seconds)` on 429.
9. **Secrets only from the environment.** Declare `required_secrets` and read
   them with `lynxgaze.config.get_secret`. Never log them or put them in argv
   (use a config file in `ctx.workdir` or an environment variable passed with
   `extra_env`).

## Skeleton

```python
from typing import ClassVar

from lynxgaze.adapters.base import RunContext, SubprocessAdapter, redact_command
from lynxgaze.classify import ensure_argv_safe
from lynxgaze.domain import (
    AdapterResult, EntityType, Finding, FindingKind, Polarity, RunStatus, Seed, SeedType,
)


class ExampleAdapter(SubprocessAdapter):
    name: ClassVar[str] = "example"            # unique; used in config and reports
    description: ClassVar[str] = "What it finds"
    seed_types = frozenset({SeedType.USERNAME})
    methodology: ClassVar[str] = "username-probe"  # same method = not independent evidence
    binary_name: ClassVar[str] = "example-tool"

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        binary = self.binary()
        if binary is None:
            return self.failed(None, "example-tool not installed", ctx, RunStatus.SKIPPED)
        argv = [binary, "--json", "--", ensure_argv_safe(seed.value)]
        proc = await ctx.sandbox.run(argv, workdir=ctx.workdir, timeout=ctx.timeout)
        ctx.store_process_output(proc)
        if not proc.ok:
            return self.failed(proc, proc.stderr_tail(), ctx)
        findings = parse(proc.stdout, ctx.stored[0].sha256)   # a pure, tested function
        return AdapterResult(
            status=RunStatus.OK,
            findings=findings,
            artifacts=list(ctx.stored),
            command=redact_command(argv),
            exit_code=proc.exit_code,
        )
```

Set `pinned_version` to the version in `tools/<name>.in`; `lynx doctor` warns
when the installed version differs.

`SubprocessAdapter.health()` finds the binary and runs `--version`; override
`version_args` or `parse_version` if the tool differs. Keyless HTTP adapters
(such as `rdap`) subclass `Adapter` and implement `health()` themselves.

Adapters for commercial APIs subclass `lynxgaze.adapters.api.ApiAdapter`: set
`required_secrets` (e.g. `("SHODAN_API_KEY",)`, read from
`LYNX_SECRET_SHODAN_API_KEY`), send every request through `self.request(...)`
(rate limit, daily budget, `Retry-After`), and use `check_status` and
`error_result`. Without the key the adapter reports `not_configured` and the
engine leaves it out of scans.

## Entity keys

Use the helpers in `lynxgaze.engine.normalize` so that the same thing found by
two tools gets the same key, for example `account_key(platform_of(url), user)`.
Infrastructure adapters state graph edges explicitly in
`attributes["relations"]`, built with `lynxgaze.adapters.infra.relation(...)`,
e.g. hostname `resolves_to` IP. The correlator turns each into an edge from the
finding's entity to the target entity, and links the seed to discovered assets
by type (a domain `has_subdomain` hostnames).

Profile data that may link accounts goes in `attributes["signals"]` as lists
under `links`, `names`, `hashes` or `handles`; the correlator uses them, and
never starts a scan from them.

## Registering

Built-in adapters are listed in `lynxgaze/adapters/registry.py`. A separate
package can add adapters through an entry point:

```toml
[project.entry-points."lynxgaze.adapters"]
example = "my_package.example:ExampleAdapter"
```

Settings come from the `adapters.<name>` section of the config file
(`enabled`, `timeout_seconds`, `binary`, `options`).

## Pinning the tool

Add `tools/<name>.in` with the exact version, lock it with hashes into
`tools/<name>.txt` (see `tools/README.md`), and list it with its licence in
`THIRD_PARTY_NOTICES.md`.

## Tests you must add

* Parser tests on **real recorded output** in `tests/fixtures/<name>/`, with the
  capture command in `tests/fixtures/CAPTURE.md`.
* A format-drift test: changed output must give a clear error, not wrong data.
* An argv test: the seed is after `--`, and unsafe flags are never present.
* An offline end-to-end test with a fake binary (see `tests/fakes.py`).
* A live test in `tests/integration/`, marked `network`.
