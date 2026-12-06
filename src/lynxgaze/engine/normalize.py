"""Canonical keys used to deduplicate entities across tools.

Two tools describe the same thing in different words (Sherlock's site "Linktree"
is Maigret's "linktr.ee"; one reports ``https://www.x.com/a/`` and the other
``http://x.com/a``). Entities are therefore keyed by canonical values:

* account: ``<platform>/<username>``, where platform is the registrable domain of
  the site (``steamcommunity.com``, ``github.com``) and the username is
  case-folded. This asserts "the handle is in use on that platform", which is
  what username checkers actually test. It does not say who owns it.
* url: lower-cased scheme and host, no ``www.``, no default port, no fragment, no
  trailing slash.
"""

from __future__ import annotations

import ast
import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import tldextract

_DEFAULT_PORTS = {"http": 80, "https": 443}


@lru_cache(maxsize=1)
def _extractor() -> tldextract.TLDExtract:
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def canonical_url(url: str) -> str:
    parts = urlsplit(url.strip())
    scheme = (parts.scheme or "https").lower()
    host = (parts.hostname or "").lower().rstrip(".")
    host = host.removeprefix("www.")
    port = parts.port
    netloc = host if port is None or _DEFAULT_PORTS.get(scheme) == port else f"{host}:{port}"
    path = parts.path.rstrip("/")
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def platform_of(url: str) -> str:
    """Registrable domain of a site URL, e.g. ``https://m.vk.com/x`` -> ``vk.com``."""
    host = (urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    if not host:
        return ""
    ext = _extractor()(host)
    registrable: str = ext.top_domain_under_public_suffix
    return registrable or host


def account_key(platform: str, username: str) -> str:
    return f"{platform.lower()}/{username.casefold()}"


def account_display(platform: str, username: str) -> str:
    return f"{username} @ {platform.lower()}"


def email_account_key(platform: str, email: str) -> str:
    """Account known only by the email it was registered with (handle unknown)."""
    return f"{platform.lower()}/email:{email.lower()}"


def email_account_display(platform: str, email: str) -> str:
    return f"{email.lower()} @ {platform.lower()}"


def username_key(username: str) -> str:
    return username.casefold()


def parse_list_literal(value: Any) -> list[str]:
    """Parse list-like fields that tools emit as JSON or Python literals."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v]
    text = str(value).strip()
    if not text:
        return []
    if text[0] == "[":
        for loader in (json.loads, ast.literal_eval):
            try:
                parsed = loader(text)
            except (ValueError, SyntaxError):
                continue
            if isinstance(parsed, list):
                return [str(v) for v in parsed if v]
    return [text]


def image_key(path: Path) -> str:
    """Entity key of an image: its content hash, so a copy at another path is the
    same image, and local paths stay out of results. Falls back to the path when
    the file is gone (for example an upload deleted by retention)."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
    except OSError:
        return f"path:{path}"
    return f"sha256:{digest.hexdigest()}"
