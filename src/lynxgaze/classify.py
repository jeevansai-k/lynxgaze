"""Seed classification and validation.

`classify` guesses the seed type of free-form input and normalizes it. When several
types are plausible (``example.com`` could be a domain or a username) the most
specific type wins and the others are returned as alternatives, so the caller can
ask the user or accept an explicit ``--type``.

Every seed that may reach a command line is also checked by
:func:`ensure_argv_safe`, which rejects values that could be read as options or
that contain control characters.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import phonenumbers
import tldextract
from email_validator import EmailNotValidError, validate_email

from lynxgaze.domain import Seed, SeedType

MAX_SEED_LENGTH = 512
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
_HOSTNAME_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_NAME_RE = re.compile(r"^[^\W\d_]+(?:[ '.-][^\W\d_]+)*\.?$")
_PHONE_CHARS_RE = re.compile(r"^\+?[\d\s().-]{6,24}$")
_IMAGE_MAGIC: dict[bytes, str] = {
    b"\xff\xd8\xff": "image/jpeg",
    b"\x89PNG\r\n\x1a\n": "image/png",
    b"GIF87a": "image/gif",
    b"GIF89a": "image/gif",
    b"II*\x00": "image/tiff",
    b"MM\x00*": "image/tiff",
}


class SeedError(ValueError):
    """Input that cannot be used as a seed."""


@dataclass(frozen=True)
class Classification:
    seed: Seed
    alternatives: tuple[SeedType, ...] = field(default_factory=tuple)

    @property
    def ambiguous(self) -> bool:
        return bool(self.alternatives)


@lru_cache(maxsize=1)
def _extractor() -> tldextract.TLDExtract:
    # Offline: use the Public Suffix List snapshot bundled with tldextract and never
    # fetch it over the network at runtime.
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def ensure_argv_safe(value: str) -> str:
    """Reject values that could be misread as command-line options or break parsing."""
    if not value:
        raise SeedError("empty value")
    if len(value) > MAX_SEED_LENGTH:
        raise SeedError(f"value longer than {MAX_SEED_LENGTH} characters")
    if value.startswith("-"):
        raise SeedError("value must not start with '-'")
    if any(unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"} for ch in value):
        raise SeedError("value contains control or invisible formatting characters")
    return value


def normalize_username(raw: str) -> str:
    value = raw.strip().removeprefix("@")
    ensure_argv_safe(value)
    if not _USERNAME_RE.fullmatch(value):
        raise SeedError(
            "username may contain letters, digits, '.', '_' and '-' (max 64), "
            "and must not start with '.' or '-'"
        )
    return value


def normalize_domain(raw: str) -> str:
    value = raw.strip().rstrip(".").lower()
    ensure_argv_safe(value)
    try:
        ascii_value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SeedError(f"invalid internationalized domain: {exc}") from exc
    labels = ascii_value.split(".")
    if len(labels) < 2 or not all(_HOSTNAME_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise SeedError("not a valid domain name")
    ext = _extractor()(ascii_value)
    if not ext.suffix or not ext.domain:
        raise SeedError("domain has no known public suffix")
    return ascii_value


def normalize_email(raw: str) -> str:
    value = raw.strip()
    ensure_argv_safe(value)
    try:
        result = validate_email(value, check_deliverability=False)
    except EmailNotValidError as exc:
        raise SeedError(str(exc)) from exc
    return f"{result.local_part}@{result.domain.lower()}"


def normalize_ip(raw: str) -> str:
    value = raw.strip()
    ensure_argv_safe(value)
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise SeedError(str(exc)) from exc


def normalize_phone(raw: str, default_region: str | None = None) -> str:
    value = raw.strip()
    ensure_argv_safe(value)
    if not _PHONE_CHARS_RE.fullmatch(value):
        raise SeedError("not a phone number")
    try:
        parsed = phonenumbers.parse(value, default_region)
    except phonenumbers.NumberParseException as exc:
        raise SeedError(f"not a phone number: {exc}") from exc
    if not phonenumbers.is_possible_number(parsed):
        raise SeedError("not a possible phone number")
    return str(phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164))


def normalize_url(raw: str) -> str:
    value = raw.strip()
    ensure_argv_safe(value)
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise SeedError("only http(s) URLs with a host are accepted")
    host = parts.hostname.lower()
    netloc = host if parts.port is None else f"{host}:{parts.port}"
    if parts.username or parts.password:
        raise SeedError("URLs with embedded credentials are not accepted")
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme}://{netloc}{path}{query}"


def normalize_name(raw: str) -> str:
    value = " ".join(raw.split())
    ensure_argv_safe(value)
    if " " not in value or not _NAME_RE.fullmatch(value):
        raise SeedError("a name needs at least two words of letters")
    return value


def detect_image(path: Path) -> str | None:
    """Return the image media type from file magic, or None if not a supported image."""
    try:
        with path.open("rb") as fh:
            head = fh.read(16)
    except OSError:
        return None
    return detect_image_bytes(head)


def detect_image_bytes(head: bytes) -> str | None:
    """The image media type of a file starting with ``head`` (16 bytes suffice)."""
    for magic, media_type in _IMAGE_MAGIC.items():
        if head.startswith(magic):
            return media_type
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    return None


def _is_file(path: Path) -> bool:
    """Like Path.is_file, but False for names the OS rejects (e.g. too long)."""
    try:
        return path.is_file()
    except (OSError, ValueError):
        return False


def normalize_image(raw: str) -> str:
    path = Path(raw.strip()).expanduser()
    if not _is_file(path):
        raise SeedError(f"image file not found: {path}")
    if detect_image(path) is None:
        raise SeedError("file is not a supported image (jpeg, png, gif, tiff, webp)")
    return str(path.resolve())


_NORMALIZERS = {
    SeedType.USERNAME: normalize_username,
    SeedType.EMAIL: normalize_email,
    SeedType.DOMAIN: normalize_domain,
    SeedType.IP: normalize_ip,
    SeedType.URL: normalize_url,
    SeedType.NAME: normalize_name,
    SeedType.IMAGE: normalize_image,
}

# Most specific first. A value that parses as several types is classified as the
# first match; the remaining matches are reported as alternatives.
_DETECTION_ORDER = (
    SeedType.URL,
    SeedType.EMAIL,
    SeedType.IP,
    SeedType.PHONE,
    SeedType.DOMAIN,
    SeedType.USERNAME,
    SeedType.NAME,
)


def normalize(raw: str, seed_type: SeedType, default_region: str | None = None) -> Seed:
    """Validate and normalize `raw` as an explicitly chosen seed type."""
    if seed_type is SeedType.PHONE:
        value = normalize_phone(raw, default_region)
    else:
        value = _NORMALIZERS[seed_type](raw)
    return Seed(raw=raw, type=seed_type, value=value)


def classify(
    raw: str, default_region: str | None = None, *, local_files: bool = True
) -> Classification:
    """Detect the seed type of free-form input.

    With ``local_files`` (the CLI), a path to an existing image file becomes an
    image seed. The dashboard passes False: text typed into a web form must
    never make the server look at its own files, not even to say whether one
    exists.
    """
    text = raw.strip()
    if not text:
        raise SeedError("empty seed")
    if len(text) > MAX_SEED_LENGTH:
        raise SeedError(f"seed longer than {MAX_SEED_LENGTH} characters")

    if local_files:
        path = Path(text).expanduser()
        if ("/" in text or "\\" in text or path.suffix) and _is_file(path):
            return Classification(normalize(text, SeedType.IMAGE))

    matches: list[Seed] = []
    for seed_type in _DETECTION_ORDER:
        try:
            matches.append(normalize(text, seed_type, default_region))
        except SeedError:
            continue
    if not matches:
        raise SeedError(
            "could not classify the seed; pass an explicit type (username, email, phone, "
            "domain, ip, url, image, name)"
        )
    primary, *rest = matches
    return Classification(primary, tuple(s.type for s in rest))
