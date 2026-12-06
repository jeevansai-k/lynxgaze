"""Checks on URLs that a remote server, not Lynx Gaze, chose.

An HTTP redirect is a server-side request to a URL the remote server picked. A
hostile or compromised server could point it at the worker's own network (the
database, the dashboard, a cloud metadata service at 169.254.169.254). Before
following one, :func:`check_redirect` requires HTTPS and a public address.

A host name is resolved and every address must be public. If the name cannot be
resolved here (for example behind a proxy that resolves names itself), names
that are obviously internal are still refused and others are allowed; the
proxy then decides where the request goes.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable

import httpx

MAX_REDIRECTS = 5
_INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet")


class UnsafeRedirectError(httpx.HTTPError):
    def __init__(self, url: str, reason: str) -> None:
        super().__init__(f"refused redirect to {url[:200]}: {reason}")


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global


async def check_redirect(url: httpx.URL) -> None:
    """Raise UnsafeRedirectError unless ``url`` is https to a public host."""
    if url.scheme != "https":
        raise UnsafeRedirectError(str(url), "only https redirects are followed")
    host = (url.host or "").rstrip(".").lower()
    if not host:
        raise UnsafeRedirectError(str(url), "no host")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not _is_public(host):
            raise UnsafeRedirectError(str(url), "not a public address")
        return
    if "." not in host or host == "localhost" or host.endswith(_INTERNAL_SUFFIXES):
        raise UnsafeRedirectError(str(url), "not a public host name")
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(
            host, url.port or 443, type=socket.SOCK_STREAM
        )
    except OSError:
        return  # not resolvable here; see the module docstring
    if not infos or not all(_is_public(str(info[4][0])) for info in infos):
        raise UnsafeRedirectError(str(url), "resolves to a non-public address")


async def get_following_safe_redirects(
    client: httpx.AsyncClient,
    url: str,
    *,
    on_request: Callable[[str], Awaitable[object]] | None = None,
) -> httpx.Response:
    """GET ``url``, following up to MAX_REDIRECTS redirects that pass the check.

    ``on_request`` (an async callable taking the URL) runs before every request,
    e.g. a rate limiter.
    """
    target = httpx.URL(url)
    for _ in range(MAX_REDIRECTS + 1):
        if on_request is not None:
            await on_request(str(target))
        response = await client.get(target, follow_redirects=False)
        location = response.headers.get("location")
        if not (response.is_redirect and location):
            return response
        target = response.url.join(location)
        await check_redirect(target)
    raise UnsafeRedirectError(str(target), f"more than {MAX_REDIRECTS} redirects")
