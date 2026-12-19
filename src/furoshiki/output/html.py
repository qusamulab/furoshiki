"""Self-contained HTML report.

Everything that comes from a scanned file (paths, section names, details)
is attacker-controlled, so every value is escaped. The page loads no
external resources and contains no JavaScript.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from html import escape

from .. import __version__
from ..report import Report
from .text import fmt_value

CSS = """
:root { color-scheme: light dark; --packed:#d64545; --suspicious:#d99a1e; --clean:#2f9e5b;
        --error:#888; --border:rgba(127,127,127,.3); }
body { font: 14px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 1100px;
       padding: 0 1rem; }
h1 { font-size: 1.4rem; margin-bottom: .2rem; }
.meta { color: #888; margin-bottom: 1.5rem; }
.tiles { display: flex; gap: .75rem; margin-bottom: 1.5rem; flex-wrap: wrap; }
.tile { border: 1px solid var(--border); border-radius: 8px; padding: .6rem 1rem; min-width: 7rem; }
.tile b { display: block; font-size: 1.5rem; }
details.file { border: 1px solid var(--border); border-radius: 8px; margin: .5rem 0; }
details.file > summary { cursor: pointer; padding: .6rem 1rem; display: flex; gap: 1rem;
                         align-items: center; list-style: none; }
details.file[open] > summary { border-bottom: 1px solid var(--border); }
.body { padding: .5rem 1rem 1rem; }
.badge { font-weight: 600; color: #fff; border-radius: 4px; padding: 0 .5rem; min-width: 6.5rem;
         text-align: center; text-transform: uppercase; font-size: .8rem; }
.packed { background: var(--packed); } .suspicious { background: var(--suspicious); }
.clean { background: var(--clean); } .error { background: var(--error); }
.score { font-variant-numeric: tabular-nums; width: 4rem; }
.path { font-family: ui-monospace, monospace; overflow-wrap: anywhere; flex: 1; }
.packers { color: var(--packed); font-weight: 600; }
table { border-collapse: collapse; width: 100%; margin: .5rem 0; }
th, td { text-align: left; padding: .25rem .5rem; border-bottom: 1px solid var(--border);
         vertical-align: top; }
td.mono, .mono { font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
.bar { height: .5rem; background: var(--packed); border-radius: 2px; }
"""


def _e(v: object) -> str:
    return escape(fmt_value(v) if not isinstance(v, str) else v, quote=True)


def _file(r: Report) -> str:
    verdict = r.verdict if not r.error else "error"
    packers = f'<span class="packers">{_e(", ".join(r.packers))}</span>' if r.packers else ""
    parts = [
        f'<details class="file"{" open" if verdict == "packed" else ""}>',
        f'<summary><span class="badge {verdict}">{_e(verdict)}</span>'
        f'<span class="score">{r.score}/100</span>'
        f'<span class="path">{_e(r.path)}</span>{packers}</summary>',
        '<div class="body">',
    ]
    if r.error:
        parts.append(f"<p>{_e(r.error)}</p></div></details>")
        return "".join(parts)
    parts.append(f'<p class="mono">format={_e(r.format)} sha256={_e(r.sha256)}</p>')
    if r.findings:
        parts.append("<table><tr><th>Rule</th><th>Points</th><th>Check</th><th>Detail</th></tr>")
        for f in r.findings:
            parts.append(f'<tr><td class="mono">{_e(f.rule_id)}</td><td>+{f.score}</td>'
                         f"<td>{_e(f.title)}</td><td>{_e(f.detail)}</td></tr>")
        parts.append("</table>")
    if r.details:
        parts.append("<table>")
        for k, v in r.details.items():
            parts.append(f'<tr><th>{_e(k)}</th><td class="mono">{_e(v)}</td></tr>')
        parts.append("</table>")
    if r.regions:
        parts.append("<table><tr><th>Name</th><th>Perms</th><th>Raw</th><th>Virtual</th>"
                     "<th>Entropy</th><th></th></tr>")
        for g in r.regions:
            width = max(0.0, min(100.0, g.entropy / 8 * 100))
            parts.append(
                f'<tr><td class="mono">{_e(g.name or "<noname>")}</td>'
                f'<td class="mono">{_e(g.perms)}</td><td class="mono">0x{g.raw_size:x}</td>'
                f'<td class="mono">0x{g.virtual_size:x}</td><td>{g.entropy:.2f}</td>'
                f'<td style="width:30%"><div class="bar" style="width:{width:.0f}%">'
                '</div></td></tr>')
        parts.append("</table>")
    parts.append("</div></details>")
    return "".join(parts)


def render(reports: list[Report]) -> str:
    counts = Counter("error" if r.error else r.verdict for r in reports)
    order = {"packed": 0, "suspicious": 1, "error": 2, "clean": 3}
    ordered = sorted(reports, key=lambda r: (order["error" if r.error else r.verdict],
                                             -r.score, r.path))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    tiles = "".join(
        f'<div class="tile"><b>{counts.get(k, 0)}</b>{k}</div>'
        for k in ("packed", "suspicious", "clean", "error"))
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
        "style-src 'unsafe-inline'\">"
        f"<title>furoshiki report</title><style>{CSS}</style></head><body>"
        f"<h1>furoshiki report</h1><div class=\"meta\">{len(reports)} files · "
        f"furoshiki {_e(__version__)} · {_e(now)}</div>"
        f'<div class="tiles">{tiles}</div>'
        + "".join(_file(r) for r in ordered)
        + "</body></html>\n"
    )
