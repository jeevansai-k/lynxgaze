"""HTTP security for the dashboard: headers, cross-site request checks, cookies.

Tool output is hostile input: scraped profile names, page titles and URLs can
carry HTML or JavaScript. Defences, in layers:

* Jinja2 autoescaping on every template (no ``|safe`` on tool data).
* A strict Content Security Policy: scripts only from this origin, no inline
  script or style, no ``eval``. Raw tool output and HTML reports are served
  in a CSP sandbox, so even a crafted file cannot run script.
* Links are made only from http(s) URLs (no ``javascript:`` or ``data:``).
* State-changing requests need the session's CSRF token, and are refused when
  the browser says they come from another origin. Cookies are HttpOnly and
  SameSite=Strict.
"""

from __future__ import annotations

import hmac
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

SESSION_COOKIE = "lynx_session"
LOGIN_COOKIE = "lynx_login_csrf"

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; "
    "base-uri 'none'"
)
#: HTML reports: their own inline styles, nothing else, no script (sandbox).
REPORT_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:"
#: Raw tool output, shown as text.
RAW_CSP = "sandbox; default-src 'none'"

_COMMON_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    # same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on
    # form posts, which the cross-origin check must refuse. Other sites get nothing.
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}
_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class SecurityMiddleware:
    """Adds security headers to every response; refuses cross-origin writes and
    request bodies over ``max_body_bytes`` (before anything is read or spooled)."""

    def __init__(self, app: ASGIApp, max_body_bytes: int = 1024 * 1024) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        refusal = self._refusal(scope)
        if refusal is not None:
            await refusal(scope, receive, self._wrap(scope, send))
            return
        await self.app(scope, receive, self._wrap(scope, send))

    def _refusal(self, scope: Scope) -> PlainTextResponse | None:
        if scope["method"] not in _UNSAFE_METHODS:
            return None
        headers = Headers(scope=scope)
        if not same_origin(headers):
            return PlainTextResponse("cross-origin request refused", status_code=403)
        length = headers.get("content-length")
        if length is None:
            if "chunked" in headers.get("transfer-encoding", "").lower():
                return PlainTextResponse("a Content-Length is required", status_code=411)
            return None
        if not length.isdigit() or int(length) > self.max_body_bytes:
            return PlainTextResponse("request too large", status_code=413)
        return None

    @staticmethod
    def _wrap(scope: Scope, send: Send) -> Send:
        static = str(scope.get("path", "")).startswith("/static/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("Content-Security-Policy", CSP)
                for name, value in _COMMON_HEADERS.items():
                    headers.setdefault(name, value)
                # Pages show personal data: never cache them. Static files are public.
                headers.setdefault("Cache-Control", "max-age=3600" if static else "no-store")
            await send(message)

        return send_with_headers


def same_origin(headers: Headers) -> bool:
    """False when the browser reports another origin (or an opaque one)."""
    origin = headers.get("origin")
    if origin is None:
        return True  # older browsers and non-browser clients; the CSRF token still applies
    if origin == "null":
        return False
    return urlsplit(origin).netloc.lower() == headers.get("host", "").lower()


def tokens_match(given: object, expected: str | None) -> bool:
    return (
        isinstance(given, str)
        and bool(expected)
        and hmac.compare_digest(given.encode(), str(expected).encode())
    )


def secure_cookies(request: Request, mode: str) -> bool:
    if mode == "always":
        return True
    if mode == "never":
        return False
    return request.url.scheme == "https"


def safe_next(value: object) -> str:
    """A local path to return to after login; anything else becomes '/'."""
    if (
        isinstance(value, str)
        and value.startswith("/")
        and not value.startswith("//")
        and "\\" not in value
        and len(value) <= 512
    ):
        return value
    return "/"
