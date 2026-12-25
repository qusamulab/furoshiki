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
from pathlib import Path

from .. import __version__
from ..catalog import RuleInfo
from ..config import DEFAULT_POLICY, LANGUAGES, Policy
from ..formats.base import HIGH_ENTROPY
from ..report import STATUSES, Report
from .labels import change_text, label
from .text import fmt_value, kind, region_heading

LABELS = {
    "bits": "Bits", "imphash": "Imphash", "rich_valid": "Rich header valid", "dotnet": ".NET",
    "entry_bytes": "Entry-point bytes", "machine": "Machine", "interp": "Interpreter",
    "program_headers": "Program headers", "section_headers": "Section headers",
    "entries": "ZIP entries", "dex_classes": "Classes per DEX", "native_libs": "Native libraries",
    "assets": "Assets", "allowed": "Allowed",
    "app": "App", "bundle_id": "Bundle ID", "executable": "Main executable",
    "embedded_binaries": "Embedded binaries", "app_store_encryption": "App Store encryption",
    "not_read": "Entries over size limits",
    "load_commands": "Load commands", "load_command_bytes": "Load command bytes",
    "bundler": "Installer / bundler",
}
HIDDEN = {"bits", "machine", "entropy_map"}  # already shown in "Type"

CSS = Path(__file__).with_name("report.css").read_text(encoding="utf-8")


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


def _profile(values: list[float], lang: str) -> str:
    bars = "".join(
        f'<span title="{i / len(values):.1%} · {v:.3f}" style="flex:1;height:{v/8:.3%};'
        f'background:var({"--packed" if v >= HIGH_ENTROPY else "--accent"})"></span>'
        for i, v in enumerate(values)
    )
    return (f'<h3>{label("Entropy map", lang)} · 0–8 bits</h3>'
            '<div style="position:relative;display:flex;align-items:end;gap:1px;'
            'height:100px;background:var(--track)">'
            f'{bars}<div style="position:absolute;bottom:{HIGH_ENTROPY/8:.1%};'
            'width:100%;border-top:1px dashed var(--muted)"></div></div>'
            '<div style="display:flex;justify-content:space-between"><span>0%</span>'
            '<span>50%</span><span>100%</span></div>')


def _chips(r: Report, lang: str) -> str:
    chips = [f'<span class="chip packer">{_e(p)}</span>' for p in r.packers]
    chips += [f'<span class="chip">{_e(b)}</span>' for b in r.bundlers]
    if r.allowed:
        chips.append(f'<span class="chip" title="{_e(r.allowed)}">{label("allowed", lang)}</span>')
    return "".join(chips)


def _thead(lang: str, *columns: tuple[str, str]) -> str:
    """Header row from (label key, CSS classes) pairs."""
    cells = "".join(
        f'<th scope="col" class="{css}">{label(key, lang)}</th>' if css
        else f'<th scope="col">{label(key, lang)}</th>'
        for key, css in columns
    )
    return f"<thead><tr>{cells}</tr></thead>"


def _overview(rows: list[tuple[int, Report]], lang: str) -> str:
    head = _thead(lang, ("Verdict", ""), ("Score", ""), ("File", ""), ("Type", "hide-sm"),
                  ("Packers", ""), ("Findings", "num hide-sm"))
    out = [f'<div class="panel"><table class="overview"><caption class="sr-only">'
           f'{label("all files", lang)}</caption>{head}<tbody>']
    for i, r in rows:
        v = _verdict(r)
        out.append(
            f'<tr class="v v-{v}"><td><span class="badge b-{v}">{label(v, lang)}</span></td>'
            f"<td>{_meter(r.score, v)}</td>"
            f'<td class="path mono"><a href="#file-{i}">{_e(r.path)}</a></td>'
            f'<td class="hide-sm">{"" if r.error else _e(kind(r))}</td>'
            f"<td>{_chips(r, lang) or '<span class=muted>—</span>'}</td>"
            f'<td class="num hide-sm">{len(r.findings)}</td></tr>')
    out.append("</tbody></table></div>")
    return "".join(out)


def _findings(r: Report, lang: str, catalog: dict[str, RuleInfo]) -> str:
    if not r.findings:
        return f'<p class="muted">{label("No rule fired.", lang)}</p>'
    top = max(f.score for f in r.findings)
    head = _thead(lang, ("Rule", ""), ("Points", ""), ("Check", ""), ("Detail", ""))
    out = [f'<h3>{label("Findings", lang)}</h3><table>{head}<tbody>']
    for f in r.findings:
        info = catalog.get(f.rule_id)
        tip = f' title="{_e(info.check)}"' if info else ""
        width = round(f.score / top * 48) if top else 0
        out.append(
            f'<tr><td class="mono"><abbr class="rule"{tip}>{_e(f.rule_id)}</abbr></td>'
            f'<td class="mono">+{f.score}<span class="pts" style="width:{width}px"></span></td>'
            f"<td>{_e(label(f.rule_id, lang, f.title))}</td><td>{_e(f.detail)}</td></tr>")
    out.append("</tbody></table>")
    return "".join(out)


def _facts(r: Report, lang: str) -> str:
    out = [f'<h3>{label("File", lang)}</h3><dl class="facts">'
           f'<dt>{label("Type", lang)}</dt><dd>{_e(kind(r))}</dd>'
           f'<dt>SHA-256</dt><dd class="mono"><span class="copy" '
           f'title="click to select">{_e(r.sha256)}</span></dd>']
    for k, val in r.details.items():
        if k in HIDDEN:
            continue
        if k == "change":
            val = change_text(val, r.score, lang)
        out.append(f'<dt>{_e(label(k, lang, LABELS.get(k, k)))}</dt><dd class="mono">{_e(val)}</dd>')
    out.append("</dl>")
    return "".join(out)


def _regions(r: Report, lang: str) -> str:
    if not r.regions:
        return ""
    head = _thead(lang, ("Name", ""), ("Perms", ""), ("Raw", "num"), ("Virtual", "num"),
                  ("Entropy", ""))
    out = [f"<h3>{label(region_heading(r), lang)}</h3><table>{head}<tbody>"]
    for g in r.regions:
        out.append(
            f'<tr><td class="mono">{_e(g.name or "<noname>")}</td>'
            f'<td class="mono">{_e(g.perms)}</td>'
            f'<td class="num mono">0x{g.raw_size:x}</td>'
            f'<td class="num mono">0x{g.virtual_size:x}</td>'
            f'<td><div class="entcell"><span class="mono">{g.entropy:.2f}</span>'
            f"{_entropy_bar(g.entropy)}</div></td></tr>")
    out.append("</tbody></table>")
    return "".join(out)


def _card(i: int, r: Report, lang: str, catalog: dict[str, RuleInfo]) -> str:
    v = _verdict(r)
    profile = r.details.get("entropy_map")
    opened = " open" if v in ("packed", "suspicious") or profile is not None else ""
    if r.error:
        body = f"<p>{_e(r.error)}</p>"
    else:
        body = "".join([
            _profile(profile, lang) if profile is not None else "",
            _findings(r, lang, catalog),
            _facts(r, lang),
            _regions(r, lang),
            f'<p class="top"><a href="#top">↑ {label("back to overview", lang)}</a></p>',
        ])
    return (
        f'<details class="card v v-{v}" id="file-{i}"{opened}>'
        f'<summary><span class="badge b-{v}">{label(v, lang)}</span>{_meter(r.score, v)}'
        f'<span class="path mono">{_e(r.path)}</span>{_chips(r, lang)}</summary>'
        f'<div class="body">{body}</div></details>')


def render(reports: list[Report], *, lang: str = "en", policy: Policy = DEFAULT_POLICY) -> str:
    if lang not in LANGUAGES:
        raise ValueError("unknown language")
    catalog = policy.catalog
    counts = Counter(_verdict(r) for r in reports)
    order = {"packed": 0, "suspicious": 1, "error": 2, "clean": 3}
    rows = list(enumerate(sorted(reports, key=lambda r: (order[_verdict(r)], -r.score, r.path))))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    radios = [f'<input class="flt" type="radio" name="flt" id="f-{k}"'
              f'{" checked" if k == "all" else ""} aria-label="show {k}">'
              for k in ("all", *STATUSES)]
    tiles = [f'<label class="t-all" for="f-all"><b>' f"{len(reports)}</b>{label('all files', lang)}</label>"]
    tiles += [f'<label class="t-{k}" for="f-{k}"><b>{counts.get(k, 0)}</b>{label(k, lang)}</label>'
              for k in STATUSES]
    hint = ("ルールごとに加点 · 判定を選んで絞り込み" if lang == "ja"
            else "each rule adds points · click a tile to filter")
    legend = (f'<p class="legend"><span><i class="f-clean"></i>{label("clean", lang)} 0–{policy.suspicious - 1}</span>'
              f'<span><i class="f-suspicious"></i>{label("suspicious", lang)} {policy.suspicious}–{policy.packed - 1}</span>'
              f'<span><i class="f-packed"></i>{label("packed", lang)} {policy.packed}–100</span>'
              f"<span>· {hint}</span></p>")

    if reports:
        main = (f"{_overview(rows, lang)}<h2>{label('Details', lang)}</h2>"
                + "".join(_card(i, r, lang, catalog) for i, r in rows))
    else:
        main = f'<div class="panel empty">{label("No files to show.", lang)}</div>'

    footer = ("静的解析のみを行い、ファイルは実行していません。高スコアは悪意の証明ではありません。"
              if lang == "ja" else "Static analysis only: no file was executed. A high score "
              "can indicate packing or obfuscation in both legitimate programs and malware.")
    return (
        f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
        "style-src 'unsafe-inline'\">"
        f"<title>furoshiki report · {counts.get('packed', 0)} packed</title>"
        f"<style>\n{CSS}</style></head><body>"
        + "".join(radios)
        + '<div class="wrap" id="top"><header>'
        f"<h1>furoshiki <span>{label('report', lang)}</span></h1>"
        f'<p class="meta">{len(reports)} {label("files", lang)} · {label("generated", lang)} {_e(now)} · furoshiki {_e(__version__)}'
        "</p></header>"
        + legend
        + f'<nav class="filters" aria-label="filter by verdict">{"".join(tiles)}</nav>'
        + f"<main>{main}</main>"
        + f"<footer>{footer}</footer></div></body></html>\n"
    )
