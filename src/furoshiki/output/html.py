"""Self-contained HTML report.

Everything that comes from a scanned file (paths, section names, details)
is attacker-controlled, so every value is escaped. The page loads no
external resources and contains no JavaScript; filtering is pure CSS
(radio inputs + :checked selectors), so the strict CSP stays intact.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from html import escape

from .. import __version__
from ..catalog import RULES
from ..formats.base import HIGH_ENTROPY
from ..report import PACKED, SUSPICIOUS, Report
from .text import fmt_value, kind

VERDICTS = ("packed", "suspicious", "clean", "error")

LABELS = {
    "bits": "Bits", "imphash": "Imphash", "rich_valid": "Rich header valid", "dotnet": ".NET",
    "entry_bytes": "Entry-point bytes", "machine": "Machine", "interp": "Interpreter",
    "program_headers": "Program headers", "section_headers": "Section headers",
    "entries": "ZIP entries", "dex_classes": "Classes per DEX", "native_libs": "Native libraries",
    "assets": "Assets",
}
HIDDEN = {"bits", "machine"}  # already shown in "Type"

CSS = """
:root {
  color-scheme: light dark;
  --bg: #f7f7f8; --card: #ffffff; --fg: #1d1d1f; --muted: #6b6b73; --border: #e2e2e6;
  --track: #ececf0; --packed: #c9302c; --suspicious: #b7791f; --clean: #2f855a;
  --error: #6b6b73; --accent: #3b5bdb; --warn: #d69e2e;
}
@media (prefers-color-scheme: dark) {
  :root { --bg: #111114; --card: #1a1a1f; --fg: #e8e8ec; --muted: #9a9aa5; --border: #2c2c34;
          --track: #2a2a31; --packed: #f0645f; --suspicious: #e9b44c; --clean: #56c288;
          --error: #9a9aa5; --accent: #8ea2ff; --warn: #e9b44c; }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg);
       font: 14px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }
.wrap { max-width: 1180px; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
a { color: var(--accent); }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 4px; }
.mono { font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; font-size: .92em; }
.muted { color: var(--muted); }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }

header h1 { font-size: 1.5rem; margin: 0; letter-spacing: -.01em; }
header h1 span { color: var(--muted); font-weight: 400; }
header .meta { color: var(--muted); margin: .25rem 0 1.25rem; }
.legend { display: flex; gap: 1rem; flex-wrap: wrap; font-size: .85rem; color: var(--muted);
          margin: 0 0 1.5rem; }
.legend i { display: inline-block; width: .7rem; height: .7rem; border-radius: 2px;
            margin-right: .35rem; vertical-align: -1px; }

/* summary tiles double as filters */
.filters { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: .75rem;
           margin-bottom: 1.5rem; }
.filters label { background: var(--card); border: 1px solid var(--border); border-radius: 10px;
                 padding: .75rem 1rem; cursor: pointer; border-top: 4px solid var(--border);
                 transition: border-color .15s, box-shadow .15s; user-select: none; }
.filters label:hover { box-shadow: 0 1px 6px rgba(0,0,0,.08); }
.filters b { display: block; font-size: 1.7rem; line-height: 1.1; font-variant-numeric: tabular-nums; }
.filters .t-packed { border-top-color: var(--packed); }
.filters .t-suspicious { border-top-color: var(--suspicious); }
.filters .t-clean { border-top-color: var(--clean); }
.filters .t-error { border-top-color: var(--error); }
.filters .t-all { border-top-color: var(--accent); }
input.flt { position: absolute; opacity: 0; pointer-events: none; }
#f-all:checked ~ .wrap .t-all, #f-packed:checked ~ .wrap .t-packed,
#f-suspicious:checked ~ .wrap .t-suspicious, #f-clean:checked ~ .wrap .t-clean,
#f-error:checked ~ .wrap .t-error { box-shadow: 0 0 0 2px var(--accent) inset; }
#f-all:focus-visible ~ .wrap .t-all, #f-packed:focus-visible ~ .wrap .t-packed,
#f-suspicious:focus-visible ~ .wrap .t-suspicious, #f-clean:focus-visible ~ .wrap .t-clean,
#f-error:focus-visible ~ .wrap .t-error { outline: 2px solid var(--accent); }
#f-packed:checked ~ .wrap .v:not(.v-packed),
#f-suspicious:checked ~ .wrap .v:not(.v-suspicious),
#f-clean:checked ~ .wrap .v:not(.v-clean),
#f-error:checked ~ .wrap .v:not(.v-error) { display: none; }

/* overview */
.panel { background: var(--card); border: 1px solid var(--border); border-radius: 10px;
         overflow-x: auto; margin-bottom: 2rem; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: .5rem .75rem; border-bottom: 1px solid var(--border);
         vertical-align: middle; }
th { font-size: .75rem; text-transform: uppercase; letter-spacing: .04em; color: var(--muted);
     font-weight: 600; }
tr:last-child td { border-bottom: 0; }
.overview td.path { max-width: 480px; overflow-wrap: anywhere; }
.overview tr:hover td { background: color-mix(in srgb, var(--accent) 6%, transparent); }
.num { text-align: right; font-variant-numeric: tabular-nums; }

.badge { display: inline-block; min-width: 6.2rem; text-align: center; padding: .1rem .5rem;
         border-radius: 999px; font-size: .72rem; font-weight: 700; letter-spacing: .05em;
         text-transform: uppercase; color: #fff; }
.b-packed { background: var(--packed); } .b-suspicious { background: var(--suspicious); }
.b-clean { background: var(--clean); } .b-error { background: var(--error); }
.meter { display: inline-flex; align-items: center; gap: .5rem; }
.meter .track { width: 90px; height: 8px; border-radius: 4px; background: var(--track);
                overflow: hidden; }
.meter .fill { display: block; height: 100%; }
.f-packed { background: var(--packed); } .f-suspicious { background: var(--suspicious); }
.f-clean { background: var(--clean); } .f-error { background: var(--error); }
.chip { display: inline-block; border: 1px solid var(--border); border-radius: 999px;
        padding: 0 .5rem; font-size: .8rem; margin: 0 .25rem .15rem 0; }
.chip.packer { border-color: var(--packed); color: var(--packed); font-weight: 600; }

/* file cards */
h2 { font-size: 1.05rem; margin: 0 0 .75rem; }
details.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px;
               margin: 0 0 .75rem; border-left: 4px solid var(--border); scroll-margin-top: 1rem; }
details.card.v-packed { border-left-color: var(--packed); }
details.card.v-suspicious { border-left-color: var(--suspicious); }
details.card.v-clean { border-left-color: var(--clean); }
details.card:target { box-shadow: 0 0 0 2px var(--accent); }
details.card > summary { cursor: pointer; padding: .75rem 1rem; display: flex; gap: .9rem;
                         align-items: center; flex-wrap: wrap; list-style: none; }
details.card > summary::-webkit-details-marker { display: none; }
details.card > summary::before { content: "▸"; color: var(--muted); transition: transform .15s; }
details.card[open] > summary::before { transform: rotate(90deg); }
details.card > summary .path { flex: 1; min-width: 12rem; overflow-wrap: anywhere; font-weight: 600; }
.body { padding: 0 1rem 1rem 2.1rem; }
.body h3 { font-size: .75rem; text-transform: uppercase; letter-spacing: .05em;
           color: var(--muted); margin: 1.1rem 0 .4rem; }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: .2rem 1rem; margin: 0; }
.facts dt { color: var(--muted); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.copy { user-select: all; cursor: text; border-bottom: 1px dashed var(--border); }
.rule { text-decoration: underline dotted; cursor: help; }
.pts { display: inline-block; height: 6px; border-radius: 3px; background: var(--packed);
       vertical-align: middle; margin-left: .4rem; opacity: .75; }
.entcell { display: flex; align-items: center; gap: .6rem; }
.ent { position: relative; flex: 0 0 160px; width: 160px; height: 8px; border-radius: 4px; background: var(--track); }
.ent .fill { position: absolute; left: 0; top: 0; bottom: 0; border-radius: 4px; }
.ent .mark { position: absolute; top: -3px; bottom: -3px; width: 2px; background: var(--fg);
             opacity: .45; }
.e-hi { background: var(--packed); } .e-mid { background: var(--warn); }
.e-lo { background: var(--muted); opacity: .6; }
.top { font-size: .8rem; }
.empty { text-align: center; color: var(--muted); padding: 3rem 1rem; }
footer { color: var(--muted); font-size: .82rem; margin-top: 2.5rem; border-top: 1px solid var(--border);
         padding-top: 1rem; }

@media (max-width: 720px) {
  .filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .overview .hide-sm { display: none; }
  .body { padding-left: 1rem; }
}
@media print {
  body { background: #fff; }
  .filters, .top { display: none; }
  details.card { break-inside: avoid; }
}
"""


def _e(v: object) -> str:
    return escape(v if isinstance(v, str) else fmt_value(v), quote=True)


def _verdict(r: Report) -> str:
    return "error" if r.error else r.verdict


def _meter(score: int, verdict: str) -> str:
    return (f'<span class="meter" role="img" aria-label="score {score} of 100">'
            f'<span class="track"><span class="fill f-{verdict}" style="width:{score}%"></span>'
            f'</span><span class="num mono">{score}</span></span>')


def _entropy_bar(value: float) -> str:
    pct = max(0.0, min(100.0, value / 8 * 100))
    mark = HIGH_ENTROPY / 8 * 100
    level = "e-hi" if value >= HIGH_ENTROPY else "e-mid" if value >= 6.5 else "e-lo"
    return (f'<div class="ent" role="img" aria-label="entropy {value:.2f} of 8">'
            f'<span class="fill {level}" style="width:{pct:.0f}%"></span>'
            f'<span class="mark" style="left:{mark:.1f}%" title="packed threshold {HIGH_ENTROPY}">'
            f"</span></div>")


def _overview(rows: list[tuple[int, Report]]) -> str:
    out = ['<div class="panel"><table class="overview"><caption class="sr-only">All files'
           '</caption><thead><tr><th scope="col">Verdict</th><th scope="col">Score</th>'
           '<th scope="col">File</th><th scope="col" class="hide-sm">Type</th>'
           '<th scope="col">Packers</th><th scope="col" class="num hide-sm">Findings</th>'
           "</tr></thead><tbody>"]
    for i, r in rows:
        v = _verdict(r)
        packers = "".join(f'<span class="chip packer">{_e(p)}</span>' for p in r.packers)
        out.append(
            f'<tr class="v v-{v}"><td><span class="badge b-{v}">{v}</span></td>'
            f"<td>{_meter(r.score, v)}</td>"
            f'<td class="path mono"><a href="#file-{i}">{_e(r.path)}</a></td>'
            f'<td class="hide-sm">{"" if r.error else _e(kind(r))}</td>'
            f"<td>{packers or '<span class=muted>—</span>'}</td>"
            f'<td class="num hide-sm">{len(r.findings)}</td></tr>')
    out.append("</tbody></table></div>")
    return "".join(out)


def _card(i: int, r: Report) -> str:
    v = _verdict(r)
    opened = " open" if v in ("packed", "suspicious") else ""
    packers = "".join(f'<span class="chip packer">{_e(p)}</span>' for p in r.packers)
    parts = [
        f'<details class="card v v-{v}" id="file-{i}"{opened}>',
        f'<summary><span class="badge b-{v}">{v}</span>{_meter(r.score, v)}'
        f'<span class="path mono">{_e(r.path)}</span>{packers}</summary><div class="body">',
    ]
    if r.error:
        parts.append(f"<p>{_e(r.error)}</p></div></details>")
        return "".join(parts)

    if r.findings:
        top = max(f.score for f in r.findings)
        parts.append('<h3>Findings</h3><table><thead><tr><th scope="col">Rule</th>'
                     '<th scope="col">Points</th><th scope="col">Check</th>'
                     '<th scope="col">Detail</th></tr></thead><tbody>')
        for f in r.findings:
            info = RULES.get(f.rule_id)
            tip = f' title="{_e(info.check)}"' if info else ""
            width = round(f.score / top * 48) if top else 0
            parts.append(
                f'<tr><td class="mono"><abbr class="rule"{tip}>{_e(f.rule_id)}</abbr></td>'
                f'<td class="mono">+{f.score}<span class="pts" style="width:{width}px"></span></td>'
                f"<td>{_e(f.title)}</td><td>{_e(f.detail)}</td></tr>")
        parts.append("</tbody></table>")
    else:
        parts.append('<p class="muted">No rule fired.</p>')

    parts.append('<h3>File</h3><dl class="facts">'
                 f'<dt>Type</dt><dd>{_e(kind(r))}</dd>'
                 f'<dt>SHA-256</dt><dd class="mono"><span class="copy" '
                 f'title="click to select">{_e(r.sha256)}</span></dd>')
    for k, val in r.details.items():
        if k in HIDDEN:
            continue
        parts.append(f'<dt>{_e(LABELS.get(k, k))}</dt><dd class="mono">{_e(val)}</dd>')
    parts.append("</dl>")

    if r.regions:
        label = "Sections" if r.format == "pe" else "Segments"
        parts.append(f'<h3>{label}</h3><table><thead><tr><th scope="col">Name</th>'
                     '<th scope="col">Perms</th><th scope="col" class="num">Raw</th>'
                     '<th scope="col" class="num">Virtual</th><th scope="col">Entropy</th>'
                     "</tr></thead><tbody>")
        for g in r.regions:
            parts.append(
                f'<tr><td class="mono">{_e(g.name or "<noname>")}</td>'
                f'<td class="mono">{_e(g.perms)}</td>'
                f'<td class="num mono">0x{g.raw_size:x}</td>'
                f'<td class="num mono">0x{g.virtual_size:x}</td>'
                f'<td><div class="entcell"><span class="mono">{g.entropy:.2f}</span>'
                f"{_entropy_bar(g.entropy)}</div></td></tr>")
        parts.append("</tbody></table>")
    parts.append('<p class="top"><a href="#top">↑ back to overview</a></p></div></details>')
    return "".join(parts)


def render(reports: list[Report]) -> str:
    counts = Counter(_verdict(r) for r in reports)
    order = {"packed": 0, "suspicious": 1, "error": 2, "clean": 3}
    rows = list(enumerate(sorted(reports, key=lambda r: (order[_verdict(r)], -r.score, r.path))))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    radios = [f'<input class="flt" type="radio" name="flt" id="f-{k}"'
              f'{" checked" if k == "all" else ""} aria-label="show {k}">'
              for k in ("all", *VERDICTS)]
    tiles = ['<label class="t-all" for="f-all"><b>' f"{len(reports)}</b>all files</label>"]
    tiles += [f'<label class="t-{k}" for="f-{k}"><b>{counts.get(k, 0)}</b>{k}</label>'
              for k in VERDICTS]
    legend = (f'<p class="legend"><span><i class="f-clean"></i>clean 0–{SUSPICIOUS - 1}</span>'
              f'<span><i class="f-suspicious"></i>suspicious {SUSPICIOUS}–{PACKED - 1}</span>'
              f'<span><i class="f-packed"></i>packed {PACKED}–100</span>'
              "<span>· each rule adds points · click a tile to filter</span></p>")

    if reports:
        main = (f"{_overview(rows)}<h2>Details</h2>"
                + "".join(_card(i, r) for i, r in rows))
    else:
        main = '<div class="panel empty">No files to show.</div>'

    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
        "style-src 'unsafe-inline'\">"
        f"<title>furoshiki report · {counts.get('packed', 0)} packed</title>"
        f"<style>{CSS}</style></head><body>"
        + "".join(radios)
        + '<div class="wrap" id="top"><header>'
        f"<h1>furoshiki <span>report</span></h1>"
        f'<p class="meta">{len(reports)} files · generated {_e(now)} · furoshiki {_e(__version__)}'
        "</p></header>"
        + legend
        + f'<nav class="filters" aria-label="filter by verdict">{"".join(tiles)}</nav>'
        + f"<main>{main}</main>"
        + "<footer>Static analysis only: no file was executed. A high score means the file "
        "hides its contents (packing / obfuscation), which malware does but so do some "
        "legitimate programs. Treat it as “needs a closer look”, not as proof.</footer>"
        "</div></body></html>\n"
    )
