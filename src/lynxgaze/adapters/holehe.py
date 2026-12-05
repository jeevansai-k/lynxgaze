"""Holehe adapter (https://github.com/megadose/holehe, GPL-3.0).

Holehe checks whether an email address is registered on ~120 sites by asking
their sign-up, login or recovery endpoints. Lynx Gaze runs it only as a
separate program (GPL boundary) and never imports it.

Verified behaviour of the pinned commit (14da70f, 2024-09-10, "holehe v1.61"):

* ``-NP`` (``--no-password-recovery``) skips the four modules that use password
  recovery (adobe, mail_ru, odnoklassniki, samsung). Those are the modules that
  return partial recovery emails and phone numbers. Lynx Gaze always passes it.
* ``-C`` (CSV export) crashes when the first result has no ``error`` key, so
  results are parsed from the text output instead: one line per site,
  ``[+]`` used, ``[-]`` not used, ``[x]`` rate limited, ``[!]`` error.
* Before scanning, Holehe asks PyPI for a newer release and, if one exists,
  runs ``pip3 install --upgrade holehe`` and exits. Lynx Gaze puts a ``pip``
  shim first on its PATH that refuses to install anything, and reports the
  attempt instead of letting a tool change itself.
* On a reserved address nobody owns (test@example.com) Holehe reported 11
  sites as "used", including two adult sites. Its positives are therefore weak
  evidence (low confidence, always ``unverified`` unless another tool agrees),
  and sensitive platforms are withheld by policy.

Anything Holehe prints after the domain on a "used" line (masked recovery
email or phone, full name, creation date) is discarded, also from the stored
output: Lynx Gaze does not collect recovery contact details.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import ClassVar

from lynxgaze.adapters.base import RunContext, SubprocessAdapter, redact_command
from lynxgaze.classify import ensure_argv_safe
from lynxgaze.domain import (
    AdapterResult,
    EntityType,
    Finding,
    FindingKind,
    Polarity,
    RunStatus,
    Seed,
    SeedType,
)
from lynxgaze.engine.normalize import email_account_display, email_account_key, platform_of
from lynxgaze.guardrails.sensitive import SensitivePolicy

# Holehe positives are weak evidence; see the module docstring.
USED_CONFIDENCE = 0.35
MOSTLY_INCONCLUSIVE_RATIO = 0.8
_MIN_RESULTS_FOR_RATIO = 20
_LINE = re.compile(r"^\[(?P<mark>[+\-x!])\] (?P<domain>[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?P<rest>.*)$")
_STATE = {
    "+": ("used", Polarity.POSITIVE),
    "-": ("not_used", Polarity.NEGATIVE),
    "x": ("rate_limited", Polarity.INCONCLUSIVE),
    "!": ("error", Polarity.INCONCLUSIVE),
}
_SELF_UPDATE_MARKER = "Holehe has just been updated"
_PIP_SHIM = (
    "#!/bin/sh\necho 'lynxgaze: installing packages from inside a tool is disabled' >&2\nexit 1\n"
)


class HoleheAdapter(SubprocessAdapter):
    name: ClassVar[str] = "holehe"
    description: ClassVar[str] = "Email registration on ~120 sites (Holehe, weak evidence)"
    seed_types = frozenset({SeedType.EMAIL})
    methodology: ClassVar[str] = "email-registration-probe"
    binary_name: ClassVar[str] = "holehe"
    pinned_version: ClassVar[str | None] = "1.61"
    # Holehe has no --version flag; its --help prints "holehe v1.61".
    version_args: ClassVar[tuple[str, ...]] = ("--help",)

    def build_argv(self, binary: str, email: str) -> list[str]:
        timeout = int(self.options.get("site_timeout", 10))
        return [
            binary,
            "--no-color",
            "--no-clear",
            "--no-password-recovery",
            "-T",
            str(timeout),
            "--",
            ensure_argv_safe(email),
        ]

    @staticmethod
    def _install_pip_shim(workdir: Path) -> Path:
        shim_dir = workdir / "shim"
        shim_dir.mkdir(parents=True, exist_ok=True)
        for name in ("pip", "pip3", "pip3.12", "pip3.13", "pip3.14"):
            shim = shim_dir / name
            shim.write_text(_PIP_SHIM)
            shim.chmod(0o755)
        return shim_dir

    async def run(self, seed: Seed, ctx: RunContext) -> AdapterResult:
        binary = self.binary()
        if binary is None:
            return self.failed(None, f"{self.binary_name!r} not installed", ctx, RunStatus.SKIPPED)
        argv = self.build_argv(binary, seed.value)
        shim_dir = self._install_pip_shim(ctx.workdir)
        path = f"{shim_dir}:{ctx.sandbox.search_path}"
        proc = await ctx.sandbox.run(
            argv, workdir=ctx.workdir, timeout=ctx.timeout, extra_env={"PATH": path}
        )
        stdout = proc.stdout.decode("utf-8", errors="replace")
        clean, withheld, stripped = sanitize_output(stdout, ctx.policy)
        artifact = ctx.store(clean.encode("utf-8"), "stdout", "text/plain")
        stderr, dropped = ctx.policy.filter_lines(proc.stderr.decode("utf-8", errors="replace"))
        ctx.store(stderr.encode("utf-8"), "stderr", "text/plain")
        ctx.withheld_lines += withheld + dropped

        if _SELF_UPDATE_MARKER in stdout:
            return self.failed(
                proc,
                "Holehe found a newer release on PyPI and tried to update itself; Lynx Gaze "
                "blocked the update. Pin and review the new version in tools/holehe.* first.",
                ctx,
                RunStatus.FAILED,
            )

        findings, stats = parse_output(clean, seed.value, artifact.sha256, ctx.policy)
        stats["withheld_sensitive"] = withheld
        stats["details_discarded"] = stripped
        if stats["results"] == 0:
            reason = "timed out" if proc.timed_out else f"no results (exit {proc.exit_code})"
            return self.failed(
                proc, f"{reason}: {proc.stderr_tail()}", ctx, retryable=not proc.timed_out
            )

        status = RunStatus.OK if proc.ok else RunStatus.PARTIAL
        error = None
        if status is RunStatus.PARTIAL:
            why = "timed out" if proc.timed_out else f"exit code {proc.exit_code}"
            error = f"results printed but tool {why}: {proc.stderr_tail(500)}"
        elif mostly_inconclusive(stats):
            status = RunStatus.PARTIAL
            error = (
                f"{stats['rate_limited'] + stats['error']} of {stats['results']} checks were "
                "rate-limited or failed; results are incomplete."
            )
        return AdapterResult(
            status=status,
            findings=findings,
            artifacts=list(ctx.stored),
            error=error,
            command=redact_command(argv),
            exit_code=proc.exit_code,
            stats=stats,
        )


def sanitize_output(text: str, policy: SensitivePolicy) -> tuple[str, int, int]:
    """Remove withheld platforms and anything after the domain on result lines.

    Returns (text, lines withheld, result lines whose extra details were removed).
    """
    kept: list[str] = []
    withheld = stripped = 0
    for line in text.splitlines():
        match = _LINE.match(line)
        if match is None:
            kept.append(line)
            continue
        if policy.withholds(platform_of("https://" + match["domain"])):
            withheld += 1
            continue
        if match["rest"].strip():
            stripped += 1
        kept.append(f"[{match['mark']}] {match['domain']}")
    return "\n".join(kept) + ("\n" if text.endswith("\n") else ""), withheld, stripped


def parse_output(
    text: str,
    email: str,
    artifact_sha256: str | None = None,
    policy: SensitivePolicy | None = None,
) -> tuple[list[Finding], dict[str, int]]:
    policy = policy or SensitivePolicy()
    stats = {"results": 0, "used": 0, "not_used": 0, "rate_limited": 0, "error": 0}
    findings: list[Finding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = _LINE.match(line)
        if match is None:
            continue
        domain = match["domain"].lower()
        platform = platform_of("https://" + domain)
        if not platform or policy.withholds(platform):
            continue
        state, polarity = _STATE[match["mark"]]
        stats["results"] += 1
        stats[state] += 1
        findings.append(
            Finding(
                adapter=HoleheAdapter.name,
                kind=FindingKind.ACCOUNT_PRESENCE,
                polarity=polarity,
                entity_type=EntityType.ACCOUNT,
                entity_key=email_account_key(platform, email),
                entity_display=email_account_display(platform, email),
                confidence=USED_CONFIDENCE if polarity is Polarity.POSITIVE else 0.0,
                attributes={"site": domain, "platform": platform, "tool_status": state},
                artifact_sha256=artifact_sha256,
                artifact_locator=f"line={line_number}",
            )
        )
    return findings, stats


def mostly_inconclusive(stats: dict[str, int]) -> bool:
    total = stats.get("results", 0)
    bad = stats.get("rate_limited", 0) + stats.get("error", 0)
    return total >= _MIN_RESULTS_FOR_RATIO and bad / total >= MOSTLY_INCONCLUSIVE_RATIO
