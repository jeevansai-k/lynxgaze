"""Core domain types shared by the engine, adapters, storage and reports.

These are plain Pydantic models with no I/O. Adapters produce `Finding` objects;
the engine turns them into `Entity`, `Relationship` and `Assessment` records.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


class SeedType(StrEnum):
    USERNAME = "username"
    EMAIL = "email"
    PHONE = "phone"
    DOMAIN = "domain"
    IP = "ip"
    URL = "url"
    IMAGE = "image"
    NAME = "name"

    @property
    def is_person_centric(self) -> bool:
        """Seeds that usually identify a natural person (personal data)."""
        return self in PERSON_CENTRIC_SEEDS

    @property
    def is_infrastructure(self) -> bool:
        return self in INFRASTRUCTURE_SEEDS


PERSON_CENTRIC_SEEDS = frozenset(
    {SeedType.USERNAME, SeedType.EMAIL, SeedType.PHONE, SeedType.NAME, SeedType.IMAGE}
)
INFRASTRUCTURE_SEEDS = frozenset({SeedType.DOMAIN, SeedType.IP, SeedType.URL})


class EntityType(StrEnum):
    USERNAME = "username"
    ACCOUNT = "account"
    EMAIL = "email"
    PHONE = "phone"
    DOMAIN = "domain"
    HOSTNAME = "hostname"
    IP = "ip"
    URL = "url"
    PERSON_NAME = "person_name"
    ORGANIZATION = "organization"
    IMAGE = "image"
    ASN = "asn"
    NETBLOCK = "netblock"


class Seed(BaseModel):
    """A validated, normalized scan input."""

    model_config = ConfigDict(frozen=True)

    raw: str
    type: SeedType
    value: str  # normalized value used for routing, caching and dedupe


class Polarity(StrEnum):
    """Whether a finding asserts presence, absence, or could not decide."""

    POSITIVE = "positive"
    NEGATIVE = "negative"
    INCONCLUSIVE = "inconclusive"


class FindingKind(StrEnum):
    ACCOUNT_PRESENCE = "account_presence"
    SIMILAR_ACCOUNT = "similar_account"
    #: Facts derived offline from the phone numbering plan (region, line type).
    PHONE_NUMBER_INFO = "phone_number_info"
    #: A hostname, IP, URL or ASN reported for a domain by an enumeration tool.
    ASSET_DISCOVERED = "asset_discovered"
    #: Live DNS answers for a name or address.
    DNS_RECORDS = "dns_records"
    #: Registration data from RDAP (registrar, dates, status, network block).
    REGISTRATION = "registration"
    #: Open ports, services and known vulnerabilities seen by an internet scanner.
    INTERNET_EXPOSURE = "internet_exposure"
    #: A vendor's reputation verdict (e.g. VirusTotal analysis statistics).
    REPUTATION = "reputation"
    #: A web page where a copy of the seed image was found.
    IMAGE_MATCH = "image_match"
    #: Metadata embedded in an image file (camera, software, dates, authorship).
    IMAGE_METADATA = "image_metadata"


class Finding(BaseModel):
    """One claim made by one tool, with a pointer back to the raw evidence."""

    adapter: str
    kind: FindingKind
    polarity: Polarity
    entity_type: EntityType
    # Canonical identity of the entity this finding is about (see engine.normalize).
    entity_key: str
    entity_display: str
    confidence: float = Field(ge=0.0, le=1.0)
    observed_at: datetime = Field(default_factory=utcnow)
    attributes: dict[str, Any] = Field(default_factory=dict)
    # sha256 of the raw artifact this finding was parsed from, plus a locator
    # inside it (CSV row number, JSON key, ...). Filled in by the adapter.
    artifact_sha256: str | None = None
    artifact_locator: str | None = None


class RunStatus(StrEnum):
    OK = "ok"
    PARTIAL = "partial"
    FAILED = "failed"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"


class RawArtifact(BaseModel):
    """Raw bytes produced by a tool, stored content-addressed."""

    name: str  # logical name, e.g. "stdout", "report.csv"
    sha256: str
    size: int
    media_type: str = "application/octet-stream"


class AdapterResult(BaseModel):
    status: RunStatus
    findings: list[Finding] = Field(default_factory=list)
    artifacts: list[RawArtifact] = Field(default_factory=list)
    error: str | None = None
    # Redacted command line, exit code and counters for the report.
    command: list[str] = Field(default_factory=list)
    exit_code: int | None = None
    stats: dict[str, int] = Field(default_factory=dict)
    tool_version: str | None = None
    # True when the failure looks transient (e.g. the tool exited before writing a
    # report) and a retry might succeed. Never set for timeouts or parse errors.
    retryable: bool = False


class HealthState(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    DISABLED = "disabled"
    #: An optional tool that needs an API key nobody has provided.
    NOT_CONFIGURED = "not_configured"


class HealthReport(BaseModel):
    adapter: str
    state: HealthState
    tool_version: str | None = None
    detail: str | None = None


class AssessmentStatus(StrEnum):
    UNVERIFIED = "unverified"
    CORROBORATED = "corroborated"
    CONTESTED = "contested"
    ANALYST_CONFIRMED = "analyst_confirmed"


class RelationshipType(StrEnum):
    HANDLE_FOUND_ON = "handle_found_on"
    #: An email address appears to be registered on a platform.
    REGISTERED_ON = "registered_on"
    SHARES_ATTRIBUTE = "shares_attribute"
    LINKS_TO = "links_to"
    MENTIONS_HANDLE = "mentions_handle"
    # Infrastructure (M4)
    HAS_SUBDOMAIN = "has_subdomain"
    RESOLVES_TO = "resolves_to"
    ALIAS_OF = "alias_of"
    USES_NAMESERVER = "uses_nameserver"
    MAIL_HANDLED_BY = "mail_handled_by"
    REVERSE_DNS = "reverse_dns"
    IN_NETBLOCK = "in_netblock"
    HOSTED_IN_ASN = "hosted_in_asn"
    REGISTERED_WITH = "registered_with"
    ALLOCATED_TO = "allocated_to"
    HAS_URL = "has_url"
    #: Reported together by a source, without a stated technical link.
    ASSOCIATED_WITH = "associated_with"
    #: A copy of the seed image appears on this page.
    APPEARS_AT = "appears_at"


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_DEGRADED = "completed_degraded"
    REFUSED = "refused"
    FAILED = "failed"
    #: Stopped by the operator, or by a worker shutting down.
    CANCELLED = "cancelled"


class JobStatus(StrEnum):
    """A queued scan's state in the worker queue."""

    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    CANCELLED = "cancelled"


class LegalBasis(StrEnum):
    OWN_ASSETS = "own_assets"
    AUTHORIZED_ENGAGEMENT = "authorized_engagement"
    RESEARCH_JOURNALISM = "research_journalism"
    SELF_LOOKUP = "self_lookup"
    OTHER = "other"
