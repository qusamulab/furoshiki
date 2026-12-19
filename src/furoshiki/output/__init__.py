"""Output writers.

``text`` and ``json`` stream one report at a time; ``html``, ``sarif`` and
``yara`` need every report first and render a single document.
"""

from __future__ import annotations

import json as _json

from ..report import Report
from . import html, sarif, text, yara

STREAMING = ("text", "json")
DOCUMENT = ("html", "sarif", "yara")
FORMATS = STREAMING + DOCUMENT


def render_line(report: Report, fmt: str, color: bool = False, verbose: bool = False,
                style: text.Style | None = None) -> str:
    if fmt == "json":
        return _json.dumps(report.to_dict(), ensure_ascii=False)
    return text.render(report, color=color, verbose=verbose, style=style)


def render_document(reports: list[Report], fmt: str) -> str:
    if fmt == "html":
        return html.render(reports)
    if fmt == "sarif":
        return sarif.render(reports)
    if fmt == "yara":
        return yara.render(reports)
    raise ValueError(f"not a document format: {fmt}")


__all__ = ["DOCUMENT", "FORMATS", "STREAMING", "render_document", "render_line"]
