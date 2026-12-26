"""Render a dependency graph (see dependency_graph.py) as one self-contained HTML file."""

from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path
from typing import Any, Dict, Optional

TOKEN = "/*__NOOR_GRAPH_JSON__*/null"
SBOM_TOKEN = "/*__NOOR_SBOM_JSON__*/null"


def _template() -> str:
    return resources.files("noorlytics").joinpath("graph_viewer", "viewer.html").read_text(encoding="utf-8")


def _embed(graph: Dict[str, Any]) -> str:
    # "<" is escaped so package names can never close the <script> block or open a comment.
    return json.dumps(graph, ensure_ascii=False).replace("<", "\\u003c")


def render_graph_html(graph: Dict[str, Any], sbom: Optional[Dict[str, Any]] = None) -> str:
    """Return the viewer page with ``graph`` (and optionally a CycloneDX ``sbom``) embedded as JSON."""
    template = _template()
    if template.count(TOKEN) != 1 or template.count(SBOM_TOKEN) != 1:
        raise RuntimeError("viewer template is missing a data placeholder")
    values = {TOKEN: _embed(graph), SBOM_TOKEN: _embed(sbom) if sbom is not None else "null"}
    # One pass over the template: a package name that happens to contain a placeholder must not be re-substituted.
    return re.sub("|".join(re.escape(t) for t in values), lambda m: values[m.group(0)], template)


def write_graph_html(graph: Dict[str, Any], out: Path, sbom: Optional[Dict[str, Any]] = None) -> Path:
    """Write the report to ``out`` (parent folders are created) and return the path."""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_graph_html(graph, sbom), encoding="utf-8")
    return out
