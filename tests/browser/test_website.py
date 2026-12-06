"""The project website (site/) in a real browser: no errors, no CSP violations,
no missing files, and every in-page link has a target. Served under /lynxgaze/,
as GitHub Pages serves it."""

from __future__ import annotations

import functools
import http.server
import re
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

pytestmark = pytest.mark.browser
SITE = Path(__file__).resolve().parents[2] / "site"


class _Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        pass

    def translate_path(self, path: str) -> str:
        path = path.split("?", 1)[0]
        if not path.startswith("/lynxgaze/"):
            return str(SITE / "missing")
        return super().translate_path("/" + path.removeprefix("/lynxgaze/"))


@pytest.fixture
def site_url() -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), functools.partial(_Handler, directory=str(SITE))
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}/lynxgaze/"
    server.shutdown()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_website_loads_cleanly(site_url: str, scheme: str) -> None:
    from playwright.sync_api import ConsoleMessage, Response, sync_playwright

    problems: list[str] = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(color_scheme=scheme, viewport={"width": 1280, "height": 900})

        def on_console(message: ConsoleMessage) -> None:
            if message.type in ("error", "warning"):
                problems.append(f"console {message.type}: {message.text}")

        def on_response(response: Response) -> None:
            if response.status >= 400:
                problems.append(f"HTTP {response.status} {response.url}")

        page.on("console", on_console)
        page.on("pageerror", lambda e: problems.append(f"page error: {e}"))
        page.on("response", on_response)
        page.goto(site_url, wait_until="networkidle")
        for y in range(0, 20000, 700):  # load the lazy images
            page.evaluate(f"window.scrollTo(0, {y})")
        page.wait_for_load_state("networkidle")
        assert page.title().startswith("Lynx Gaze")
        anchors = page.eval_on_selector_all(
            "a[href^='#']", "els => els.map(e => e.getAttribute('href'))"
        )
        for anchor in anchors:
            assert page.locator(anchor).count() == 1, f"no target for {anchor}"
        broken = page.eval_on_selector_all(
            "img", "els => els.filter(e => !e.complete || e.naturalWidth === 0).map(e => e.src)"
        )
        assert broken == []
        browser.close()
    assert problems == [], "\n".join(problems)


def test_website_files_are_local() -> None:
    """No CDN, font service or analytics: every asset comes from the site itself."""
    for page in SITE.glob("*.html"):
        html = page.read_text()
        for url in re.findall(r'(?:src|href)="(https?://[^"]+)"', html):
            assert url.startswith(("https://github.com/", "https://docs.astral.sh/")) or (
                url.startswith("https://jeevansai-k.github.io/lynxgaze/")
            ), url
        assert "<script>" not in html and " style=" not in html  # CSP: no inline code
