"""Configuration: one YAML file plus `LYNX_*` environment variables.

Precedence (highest first): explicit overrides, environment variables, YAML file,
built-in defaults. Nested values can be set from the environment with a double
underscore, e.g. ``LYNX_ADAPTERS__SHERLOCK__TIMEOUT_SECONDS=120``.

Secrets (API keys, tokens, passwords) are never read from the YAML file. They come
from environment variables only, through :func:`get_secret`.
"""

from __future__ import annotations

import os
import re
from contextvars import ContextVar
from datetime import date
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    YamlConfigSettingsSource,
)

CONFIG_ENV_VAR = "LYNX_CONFIG"
SECRET_ENV_PREFIX = "LYNX_SECRET_"  # noqa: S105 - an env var prefix, not a secret
_SECRET_KEY_PATTERN = re.compile(r"(api[_-]?key|token|secret|password|passwd|credential)", re.I)

_yaml_path: ContextVar[Path | None] = ContextVar("lynx_yaml_path", default=None)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LogSettings(_Strict):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    format: Literal["console", "json"] = "console"


class SandboxSettings(_Strict):
    memory_mb: int = Field(default=2048, ge=128)
    max_open_files: int = Field(default=4096, ge=64)
    max_output_mb: int = Field(default=50, ge=1)
    kill_grace_seconds: float = Field(default=5.0, ge=0.0)
    # Extra directories searched for tool binaries, before PATH.
    tools_bin_dirs: list[Path] = Field(default_factory=lambda: [Path("/opt/lynx-tools/bin")])
    # Environment variables copied into the tool process. Everything else is dropped.
    passthrough_env: list[str] = Field(
        default_factory=lambda: [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "no_proxy",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
        ]
    )


class AdapterSettings(_Strict):
    enabled: bool = True
    timeout_seconds: float = Field(default=300.0, gt=0)
    binary: str | None = None
    # Extra attempts after a failure the adapter marks as transient (never after a
    # timeout or a parse error), with exponential backoff and jitter.
    retries: int = Field(default=1, ge=0, le=5)
    retry_backoff_seconds: float = Field(default=5.0, ge=0)
    # How many runs of this tool may execute at once in one Lynx Gaze process.
    max_concurrent_runs: int = Field(default=1, ge=1)
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("options")
    @classmethod
    def _no_secrets_in_options(cls, value: dict[str, Any]) -> dict[str, Any]:
        for key in value:
            if _SECRET_KEY_PATTERN.search(key):
                raise ValueError(
                    f"option {key!r} looks like a secret; secrets must come from "
                    f"environment variables ({SECRET_ENV_PREFIX}*), not the config file"
                )
        return value


class ScopeDefinition(_Strict):
    """An authorized target set, e.g. an organization's own assets or an engagement."""

    name: str = Field(min_length=1)
    authorization_ref: str = Field(min_length=1, description="Contract, ticket or SOW reference")
    valid_until: date | None = None
    domains: list[str] = Field(default_factory=list)
    cidrs: list[IPv4Network | IPv6Network] = Field(default_factory=list)
    email_domains: list[str] = Field(default_factory=list)

    @field_validator("domains", "email_domains")
    @classmethod
    def _lower(cls, value: list[str]) -> list[str]:
        return [v.strip().lower().rstrip(".") for v in value if v.strip()]


class ScopeSettings(_Strict):
    # strict: infrastructure seeds (domain, ip, url) must match an active scope.
    # permissive: out-of-scope infrastructure seeds are allowed but logged loudly.
    enforcement: Literal["strict", "permissive"] = "strict"
    scopes: list[ScopeDefinition] = Field(default_factory=list)


class CircuitBreakerSettings(_Strict):
    # After this many consecutive failed runs, a tool is skipped ("circuit open")...
    failure_threshold: int = Field(default=3, ge=1)
    # ...for this long; then one trial run decides whether it is healthy again.
    cooldown_minutes: float = Field(default=30.0, ge=0)


class RateLimitSettings(_Strict):
    """Per-host request rate for adapters that make HTTP requests themselves."""

    per_second: float = Field(default=1.0, gt=0)
    burst: int = Field(default=2, ge=1)
    hosts: dict[str, float] = Field(
        default_factory=lambda: {
            "api.shodan.io": 1.0,  # Shodan API: 1 request per second
            "www.virustotal.com": 4 / 60,  # VirusTotal public API: 4 requests per minute
        },
        description="host -> requests/second",
    )


class WebSettings(_Strict):
    """The web dashboard (``lynx web``)."""

    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    session_hours: float = Field(default=12.0, gt=0, le=24 * 30)
    login_max_failures: int = Field(default=5, ge=1, le=100)
    login_lockout_minutes: float = Field(default=15.0, gt=0)
    #: "auto" marks cookies Secure when the request arrived over HTTPS.
    secure_cookies: Literal["auto", "always", "never"] = "auto"
    #: Reverse proxies whose X-Forwarded-For/-Proto headers are trusted (IPs).
    trusted_proxies: list[str] = Field(default_factory=list)
    #: Run the worker inside the web process (one-machine setups without Compose).
    embedded_worker: bool = False
    #: Created at first start when no user exists and LYNX_SECRET_ADMIN_PASSWORD is set.
    bootstrap_admin: str = "admin"
    #: Largest image upload; requests bigger than this (plus 1 MB of form) are refused.
    max_upload_mb: float = Field(default=20.0, gt=0, le=200)


class PivotSettings(_Strict):
    """Depth-1 follow-up scans of in-scope infrastructure (opt-in per scan)."""

    #: Most follow-up scans one scan may start; the highest-scoring hosts go first.
    max_children: int = Field(default=20, ge=1, le=500)


class WorkerSettings(_Strict):
    """The background worker that runs scans queued by the web app."""

    #: Scans run at the same time by one worker process.
    concurrency: int = Field(default=2, ge=1, le=32)
    poll_seconds: float = Field(default=2.0, gt=0)
    heartbeat_seconds: float = Field(default=10.0, gt=0)
    #: A running job without a heartbeat for this long is marked failed.
    stale_after_seconds: float = Field(default=120.0, gt=0)
    #: How often the worker deletes expired scans (retention_auto_purge).
    purge_interval_minutes: float = Field(default=60.0, gt=0)
    #: On shutdown, running scans get this long to finish before they are cancelled.
    shutdown_grace_seconds: float = Field(default=20.0, ge=0)

    @model_validator(mode="after")
    def _stale_after_heartbeats(self) -> WorkerSettings:
        if self.stale_after_seconds < 3 * self.heartbeat_seconds:
            raise ValueError("stale_after_seconds must be at least 3 x heartbeat_seconds")
        return self


def _default_adapters() -> dict[str, AdapterSettings]:
    return {
        "sherlock": AdapterSettings(
            timeout_seconds=300,
            options={"site_timeout": 20, "use_local_data": True},
        ),
        "maigret": AdapterSettings(
            timeout_seconds=600,
            options={"top_sites": 500, "site_timeout": 20, "max_connections": 50, "retries": 1},
        ),
        # Archived, frozen dataset: off unless an operator turns it on.
        "whatsmyname": AdapterSettings(
            enabled=False,
            timeout_seconds=600,
            options={"site_timeout": 15, "max_concurrency": 20},
        ),
        "holehe": AdapterSettings(timeout_seconds=300, options={"site_timeout": 10}),
        "phoneinfo": AdapterSettings(timeout_seconds=30, retries=0),
        "amass": AdapterSettings(timeout_seconds=1200, options={"idle_timeout_minutes": 3}),
        "theHarvester": AdapterSettings(timeout_seconds=600, options={"limit": 500}),
        "dnsrecords": AdapterSettings(timeout_seconds=30, options={"lifetime": 5.0}),
        "rdap": AdapterSettings(timeout_seconds=60, options={"timeout": 20}),
        # Optional API tools: they run only when their LYNX_SECRET_* key is set.
        # daily_request_limit is a safety cap against quota overruns and bills.
        "shodan": AdapterSettings(
            timeout_seconds=60, options={"daily_request_limit": 100, "domain_lookup": False}
        ),
        "censys": AdapterSettings(timeout_seconds=60, options={"daily_request_limit": 100}),
        "virustotal": AdapterSettings(timeout_seconds=120, options={"daily_request_limit": 450}),
        # Offline. Location and device serial numbers are withheld unless enabled.
        "exiftool": AdapterSettings(
            timeout_seconds=60,
            options={"max_file_mb": 50, "include_gps": False, "include_serial_numbers": False},
        ),
        # Uploads the image to TinEye: off unless an operator turns it on.
        "tineye": AdapterSettings(
            enabled=False, timeout_seconds=120, options={"daily_request_limit": 25, "limit": 50}
        ),
    }


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="LYNX_",
        env_nested_delimiter="__",
        extra="forbid",
    )

    operator: str | None = None
    data_dir: Path = Path("data")
    database_url: str | None = None
    retention_days: int = Field(default=30, ge=1)
    # Delete expired scans automatically before each new scan.
    retention_auto_purge: bool = True
    cache_ttl_hours: float = Field(default=24.0, ge=0)
    max_parallel_adapters: int = Field(default=4, ge=1)
    # Extra platforms (registrable domains) whose results are never stored, on top
    # of the built-in special-category list in lynxgaze.guardrails.sensitive.
    withheld_platforms: list[str] = Field(default_factory=list)
    log: LogSettings = Field(default_factory=LogSettings)
    sandbox: SandboxSettings = Field(default_factory=SandboxSettings)
    scope: ScopeSettings = Field(default_factory=ScopeSettings)
    circuit_breaker: CircuitBreakerSettings = Field(default_factory=CircuitBreakerSettings)
    rate_limit: RateLimitSettings = Field(default_factory=RateLimitSettings)
    adapters: dict[str, AdapterSettings] = Field(default_factory=_default_adapters)
    worker: WorkerSettings = Field(default_factory=WorkerSettings)
    pivot: PivotSettings = Field(default_factory=PivotSettings)
    web: WebSettings = Field(default_factory=WebSettings)

    @field_validator("adapters", mode="before")
    @classmethod
    def _merge_adapter_defaults(cls, value: Any) -> Any:
        """Merge configured adapters over the built-in defaults instead of replacing them.

        Without this, a config that mentions only some tools would drop the
        defaults of the others (for example ``whatsmyname: enabled: false``).
        """
        merged: dict[str, dict[str, Any]] = {
            name: s.model_dump() for name, s in _default_adapters().items()
        }
        for name, override in (value or {}).items():
            if isinstance(override, AdapterSettings):
                override = override.model_dump(exclude_unset=True)
            if not isinstance(override, dict):
                merged[name] = override
                continue
            base = merged.get(name, {})
            options = {**base.get("options", {}), **(override.get("options") or {})}
            merged[name] = {**base, **override, "options": options}
        return merged

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        sources: list[PydanticBaseSettingsSource] = [init_settings, env_settings]
        path = _yaml_path.get()
        if path is not None:
            sources.append(YamlConfigSettingsSource(settings_cls, yaml_file=path))
        return tuple(sources)

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{(self.data_dir / 'lynxgaze.db').resolve()}"

    @property
    def artifacts_dir(self) -> Path:
        return self.data_dir / "artifacts"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    def adapter(self, name: str) -> AdapterSettings:
        return self.adapters.get(name) or AdapterSettings()


def find_config_file(explicit: Path | None = None) -> Path | None:
    """Locate the YAML config: explicit path, $LYNX_CONFIG, ./lynxgaze.yaml, XDG config."""
    if explicit is not None:
        if not explicit.is_file():
            raise FileNotFoundError(f"config file not found: {explicit}")
        return explicit
    env_path = os.environ.get(CONFIG_ENV_VAR)
    if env_path:
        path = Path(env_path)
        if not path.is_file():
            raise FileNotFoundError(f"{CONFIG_ENV_VAR} points to a missing file: {path}")
        return path
    candidates = [Path("lynxgaze.yaml")]
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    candidates.append(base / "lynxgaze" / "config.yaml")
    return next((p for p in candidates if p.is_file()), None)


def load_settings(config_path: Path | None = None, **overrides: Any) -> Settings:
    path = find_config_file(config_path)
    token = _yaml_path.set(path)
    try:
        return Settings(**overrides)
    finally:
        _yaml_path.reset(token)


def get_secret(name: str) -> str | None:
    """Read a secret such as ``SHODAN_API_KEY`` from ``LYNX_SECRET_SHODAN_API_KEY``."""
    value = os.environ.get(f"{SECRET_ENV_PREFIX}{name.upper()}")
    return value or None
