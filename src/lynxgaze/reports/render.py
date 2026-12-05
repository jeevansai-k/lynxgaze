"""Render a report as JSON, GraphML or HTML."""

from __future__ import annotations

import io
from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit

import networkx as nx
from jinja2 import Environment, PackageLoader, select_autoescape

from lynxgaze.reports.model import Report


class ReportFormat(StrEnum):
    JSON = "json"
    GRAPHML = "graphml"
    HTML = "html"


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


def to_html(report: Report) -> str:
    entities = {e.id: e for e in report.entities}
    findings_by_entity: dict[str, list[object]] = {}
    for f in report.findings:
        findings_by_entity.setdefault(f.entity_id, []).append(f)
    template = _env.get_template("report.html.j2")
    return template.render(r=report, entities=entities, findings_by_entity=findings_by_entity)


_RENDERERS = {
    ReportFormat.JSON: to_json,
    ReportFormat.GRAPHML: to_graphml,
    ReportFormat.HTML: to_html,
}


def write_reports(report: Report, out_dir: Path, formats: Iterable[ReportFormat]) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        path = out_dir / f"lynxgaze-{report.scan.id}.{fmt.value}"
        path.write_text(_RENDERERS[fmt](report), encoding="utf-8")
        written.append(path)
    return written
