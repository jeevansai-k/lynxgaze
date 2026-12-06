"""Browser smoke test: a real Chromium logs in, runs a scan and reads the results.

Run with ``uv run pytest -m browser`` (CI installs the browser with
``playwright install --with-deps chromium``). The tool returns hostile output;
the test fails on any dialog the page did not ask for, any script error and any
Content Security Policy violation.
"""

from __future__ import annotations

import os
import re
import socket
import threading
import time
from collections.abc import Iterator

import pytest
import uvicorn

from lynxgaze.auth import Role
from lynxgaze.config import Settings, WorkerSettings
from lynxgaze.domain import SeedType
from lynxgaze.web import create_app
from lynxgaze.web.app import WebState

from ..fakes import TAGGED_JPEG, XSS, FakeAdapter, hostile_findings

pytestmark = pytest.mark.browser
PASSWORD = "a long enough browser test password"
#: Optional path for a full-page screenshot of the results (read before the
#: test fixtures clear LYNX_* variables).
SCREENSHOT = os.environ.get("LYNX_SMOKE_SCREENSHOT")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def server(settings: Settings) -> Iterator[str]:
    settings.worker = WorkerSettings(poll_seconds=0.2, heartbeat_seconds=0.2, stale_after_seconds=5)
    settings.web = settings.web.model_copy(update={"embedded_worker": True})
    adapter = FakeAdapter("fake", findings=hostile_findings(), delay=1.5)
    images = FakeAdapter("imgfake")
    images.seed_types = frozenset({SeedType.IMAGE})  # type: ignore[misc]
    app = create_app(settings, adapters={"fake": adapter, "imgfake": images})
    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", server_header=False)
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            raise RuntimeError("the dashboard did not start")
        time.sleep(0.05)
    state: WebState = app.state.web
    state.accounts.create("alice", PASSWORD, Role.ANALYST, actor="setup")
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=20)


def test_login_scan_and_results_in_a_real_browser(server: str) -> None:
    from playwright.sync_api import Dialog, expect, sync_playwright

    problems: list[str] = []

    def on_dialog(dialog: Dialog) -> None:
        if dialog.type == "confirm" and dialog.message.startswith("Delete this scan"):
            dialog.accept()
            return
        problems.append(f"unexpected {dialog.type} dialog: {dialog.message}")
        dialog.dismiss()

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        page.on("dialog", on_dialog)
        page.on("pageerror", lambda exc: problems.append(f"page error: {exc}"))
        page.on(
            "console",
            lambda msg: (
                problems.append(f"console {msg.type}: {msg.text}")
                if msg.type in ("error", "warning")
                else None
            ),
        )

        response = page.goto(server + "/")
        assert response is not None
        assert "script-src 'self'" in response.headers["content-security-policy"]
        expect(page).to_have_url(re.compile(r"/login\?next=/$"))
        page.fill("input[name=username]", "alice")
        page.fill("input[name=password]", PASSWORD)
        page.click("button:has-text('Log in')")

        expect(page).to_have_url(re.compile(r"/terms$"))
        page.check("input[name=accept]")
        page.click("button:has-text('Accept and continue')")

        expect(page.get_by_role("heading", name="New scan")).to_be_visible()
        page.fill("input[name=seed]", "mozilla")
        page.fill("textarea[name=purpose]", "checking my own accounts in a browser")
        page.select_option("select[name=legal_basis]", "self_lookup")
        page.click("button:has-text('Queue scan')")

        expect(page).to_have_url(re.compile(r"/scans/[0-9a-f]{32}$"))
        status = page.locator("#scan-status")
        expect(status).to_contain_text(re.compile("pending|running"))
        # app.js polls the status and reloads the page when the worker is done.
        expect(status).to_contain_text("completed", timeout=30_000)

        results = page.locator("table.results")
        expect(results).to_contain_text(XSS)  # shown as text, not run
        assert page.locator("table.results a[href^='javascript:']").count() == 0
        expect(page.locator("#graph canvas").first).to_be_attached()
        page.locator("#graph").click(position={"x": 5, "y": 5})  # an empty spot: no error

        if SCREENSHOT:
            page.screenshot(path=SCREENSHOT, full_page=True)

        with page.expect_popup() as popup:
            page.click("a:has-text('HTML')")
        report = popup.value
        report.wait_for_load_state()
        expect(report.locator("body")).to_contain_text("mozilla")
        report.close()

        page.click("button:has-text('Delete')")  # confirm dialog accepted above
        expect(page).to_have_url(re.compile(r"/\?msg=deleted$"))
        expect(page.locator(".notice")).to_contain_text("deleted")

        page.set_input_files("input[name=image]", str(TAGGED_JPEG))  # an image seed
        page.fill("textarea[name=purpose]", "provenance check of a published photo")
        page.select_option("select[name=legal_basis]", "research_journalism")
        page.click("button:has-text('Queue scan')")
        expect(page.get_by_role("heading", level=1)).to_contain_text("image")
        expect(page.locator("#scan-status")).to_contain_text("completed", timeout=30_000)
        browser.close()

    assert problems == [], "\n".join(problems)
