from __future__ import annotations

import shutil
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from lynxgaze.reports import render
from lynxgaze.reports.model import Report
from lynxgaze.reports.render import PdfUnavailableError, to_pdf

try:
    import weasyprint  # noqa: F401

    HAVE_PDF = True
except (ImportError, OSError):
    HAVE_PDF = False

needs_pdf = pytest.mark.skipif(not HAVE_PDF, reason="WeasyPrint/Pango not installed")


@needs_pdf
def test_pdf_contains_the_report(report: Report, tmp_path: Path) -> None:
    pdf = to_pdf(report)
    assert pdf.startswith(b"%PDF-")
    pdftotext = shutil.which("pdftotext")
    if pdftotext:
        out = tmp_path / "r.pdf"
        out.write_bytes(pdf)
        text = subprocess.run(
            [pdftotext, str(out), "-"], capture_output=True, text=True, check=True
        ).stdout
        assert "Lynx Gaze report" in text
        assert "Results are leads, not facts" in text
        assert "mozilla" in text


@pytest.fixture
def http_hits() -> Iterator[tuple[str, list[str]]]:
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            hits.append(self.path)
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", hits
    server.shutdown()


@needs_pdf
def test_pdf_rendering_never_fetches_external_resources(
    report: Report,
    http_hits: tuple[str, list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base, hits = http_hits
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(var, raising=False)  # make a fetch, if any, reach the local server
    hostile = (
        f'<html><head><link rel="stylesheet" href="{base}/s.css"></head>'
        f'<body><img src="{base}/i.png"><p style="background:url({base}/b.png)">x</p></body></html>'
    )
    monkeypatch.setattr(render, "to_html", lambda _r, **_kw: hostile)
    assert to_pdf(report).startswith(b"%PDF-")
    assert hits == []


def test_missing_pdf_engine_is_a_clear_error(
    report: Report, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "weasyprint", None)
    with pytest.raises(PdfUnavailableError, match="Pango"):
        to_pdf(report)
