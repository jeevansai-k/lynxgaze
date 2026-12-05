"""Render a report as JSON, GraphML, HTML or PDF.

The PDF is the HTML report laid out for print by WeasyPrint (BSD). WeasyPrint
needs the Pango library; without it, PDF output fails with a clear message and
the other formats still work. External resources are never fetched while
rendering, so tool output cannot make the renderer contact a server.
"""

from __future__ import annotations

import io
from collections.abc import Callable, Iterable
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit

import networkx as nx
from jinja2 import Environment, PackageLoader, select_autoescape

from lynxgaze.reports.model import Report


class PdfUnavailableError(RuntimeError):
    """WeasyPrint or its system libraries (Pango) are missing."""


class ReportFormat(StrEnum):
    JSON = "json"
    GRAPHML = "graphml"
    HTML = "html"
    PDF = "pdf"


def to_json(report: Report) -> str:
    return report.model_dump_json(indent=2) + "\n"


def to_graph(report: Report) -> nx.MultiDiGraph:
    graph = nx.MultiDiGraph(
        scan_id=report.scan.id,
        seed=report.scan.seed.value,
        seed_type=report.scan.seed.type,
        generated_at=report.generated_at.isoformat(),
    )
    for e in report.entities:
        attrs: dict[str, str | float] = {"type": e.type, "key": e.key, "label": e.display}
        if e.score is not None:
            attrs["score"] = e.score
        if e.status:
            attrs["status"] = e.status
        if e.sources:
            attrs["sources"] = ",".join(e.sources)
        graph.add_node(e.id, **attrs)
    for r in report.relationships:
        edge_attrs: dict[str, str | float] = {"type": r.type, "confidence": r.confidence}
        for k, v in r.attributes.items():
            edge_attrs[f"attr_{k}"] = str(v)
        graph.add_edge(r.src, r.dst, **edge_attrs)
    return graph


def to_graphml(report: Report) -> str:
    buffer = io.BytesIO()
    nx.write_graphml(to_graph(report), buffer, encoding="utf-8", prettyprint=True)
    return buffer.getvalue().decode("utf-8")


_env = Environment(
    loader=PackageLoader("lynxgaze", "reports/templates"),
    autoescape=select_autoescape(["html", "j2"], default=True),
    trim_blocks=True,
    lstrip_blocks=True,
)


def _is_web_url(value: object) -> bool:
    """Only http(s) URLs become links; tool output may contain javascript: or data: URLs."""
    return isinstance(value, str) and urlsplit(value).scheme in {"http", "https"}


_env.tests["is_web_url"] = _is_web_url
_env.filters["is_web_url"] = _is_web_url


def to_html(report: Report, *, print_mode: bool = False) -> str:
    """Render HTML. ``print_mode`` gives the compact layout used for the PDF."""
    entities = {e.id: e for e in report.entities}
    findings_by_entity: dict[str, list[object]] = {}
    for f in report.findings:
        findings_by_entity.setdefault(f.entity_id, []).append(f)
    template = _env.get_template("report.html.j2")
    return template.render(
        r=report, entities=entities, findings_by_entity=findings_by_entity, print_mode=print_mode
    )


def to_pdf(report: Report) -> bytes:
    try:
        from weasyprint import HTML
        from weasyprint.urls import URLFetcher
    except (ImportError, OSError) as exc:  # OSError: Pango/HarfBuzz not installed
        raise PdfUnavailableError(
            "PDF output needs WeasyPrint and the Pango library "
            "(Debian/Ubuntu: apt install libpango-1.0-0 libpangoft2-1.0-0). "
            f"Cause: {exc}"
        ) from exc

    class _NoExternalResources(URLFetcher):  # type: ignore[misc]
        def fetch(self, url: str, headers: object = None) -> object:
            raise ValueError(f"external resources are disabled in reports: {url[:80]}")

    html = to_html(report, print_mode=True)
    document = HTML(string=html, base_url=None, url_fetcher=_NoExternalResources())
    pdf: bytes = document.write_pdf()
    return pdf


_RENDERERS: dict[ReportFormat, Callable[[Report], str | bytes]] = {
    ReportFormat.JSON: to_json,
    ReportFormat.GRAPHML: to_graphml,
    ReportFormat.HTML: to_html,
    ReportFormat.PDF: to_pdf,
}


def write_reports(report: Report, out_dir: Path, formats: Iterable[ReportFormat]) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        path = out_dir / f"lynxgaze-{report.scan.id}.{fmt.value}"
        content = _RENDERERS[fmt](report)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        written.append(path)
    return written
