"""Human-readable terminal output.

Layout (colour and bars only when writing to a terminal):

    PACKED      100 ██████████  pe/cli-64.upx.exe  · PE 64-bit · UPX
       +45  FR002  Entry point matches packer stub  UPX pattern: 53 56 57 ...
       +40  FR001  Known packer section name        UPX section(s): UPX0, UPX1

Non-terminal output (pipes, files) keeps every detail untruncated so it
stays greppable.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..formats.base import HIGH_ENTROPY
from ..report import STATUSES, Report
from ..scan import BatchScan
from .labels import change_text, label

VERDICT_COLOR = {"packed": "31", "suspicious": "33", "clean": "32", "error": "35"}


@dataclass
class Style:
    color: bool = False
    unicode: bool = True
    width: int | None = None  # truncate finding details to this width (terminal only)

    lang: str = "en"

    def sgr(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def bold(self, t: str) -> str:
        return self.sgr(t, "1")

    def dim(self, t: str) -> str:
        return self.sgr(t, "2")

    def verdict(self, t: str, verdict: str) -> str:
        return self.sgr(t, "1;" + VERDICT_COLOR.get(verdict, "0"))

    def bar(self, score: int, verdict: str) -> str:
        if not self.color:
            return ""
        full, empty = ("█", "░") if self.unicode else ("#", "-")
        n = round(score / 10)
        filled = self.sgr(full * n, VERDICT_COLOR[verdict]) if n else ""
        rest = self.dim(empty * (10 - n)) if n < 10 else ""
        return " " + filled + rest

    @property
    def dot(self) -> str:
        return "·" if self.unicode else "|"


def fmt_value(v: object) -> str:
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, list):
        return " / ".join(fmt_value(x) for x in v) or "-"
    if isinstance(v, dict):
        return ", ".join(f"{k}: {fmt_value(x)}" for k, x in v.items()) or "-"
    return str(v)


def kind(r: Report) -> str:
    d = r.details
    if r.format == "pe":
        k = f"PE {d.get('bits', '?')}-bit"
        return k + " .NET" if d.get("dotnet") else k
    if r.format == "elf":
        return f"ELF {d.get('machine', '?')}"
    if r.format == "apk":
        return "APK"
    if r.format == "ipa":
        return f"IPA {', '.join(d['architectures'])}".rstrip()
    if r.format == "macho":
        return "Mach-O " + ", ".join(d["architectures"])
    return r.format.upper()


def region_heading(r: Report) -> str:
    """Label key for the region table."""
    return "Sections" if r.format == "pe" else "Segments"


def _truncate(text: str, room: int, style: Style) -> str:
    if style.width is None or room <= 8 or len(text) <= room:
        return text
    return text[: room - 1] + ("…" if style.unicode else "~")


def _verbose_lines(r: Report, style: Style) -> list[str]:
    lines = [style.dim(f"   sha256 {r.sha256}")]
    if r.details:
        details = "  ".join(
            f"{k}={fmt_value(v)}"
            for k, v in r.details.items()
            if k not in ("entropy_map", "change", "allowed")  # shown above the findings
        )
        lines.append(style.dim(f"   {details}"))
    if r.regions:
        lines.append(style.dim(f"   {label(region_heading(r), style.lang).lower()}"))
    for g in r.regions:
        ent = f"{g.entropy:.2f}"
        if g.entropy >= HIGH_ENTROPY:
            ent = style.verdict(ent, "packed")
        lines.append(
            f"     {g.name or '<noname>':<10} {g.perms}  raw 0x{g.raw_size:<8x} "
            f"virt 0x{g.virtual_size:<8x} entropy {ent}"
        )
    return lines


def render(
    r: Report, color: bool = False, verbose: bool = False, style: Style | None = None
) -> str:
    style = style or Style(color=color)
    if r.error:
        badge = style.verdict(label("error", style.lang).upper(), "error")
        return f"{badge:<10}       {r.path}\n   {style.dim(r.error)}"

    badge = style.verdict(f"{label(r.verdict, style.lang).upper():<10}", r.verdict)
    meta = [kind(r)] + [", ".join(names) for names in (r.packers, r.bundlers) if names]
    head = (
        f"{badge} {r.score:>3}{style.bar(r.score, r.verdict)}  {style.bold(r.path)}  "
        + style.dim(f"{style.dot} " + f" {style.dot} ".join(meta))
    )
    lines = [head]

    if r.allowed:
        lines.append(f"   {label('allowed', style.lang)}: {r.allowed}")
    if "change" in r.details:
        lines.append("   " + change_text(r.details["change"], r.score, style.lang))
    if "entropy_map" in r.details:
        bars = "▁▂▃▄▅▆▇█" if style.unicode else " .:-=+*#"
        graph = "".join(bars[min(7, int(v))] for v in r.details["entropy_map"])
        lines.append(f"   {label('Entropy map', style.lang)}  0% {graph} 100%")
    titles = [label(f.rule_id, style.lang, f.title) for f in r.findings]
    title_w = max(map(len, titles), default=0)
    for f, title in zip(r.findings, titles, strict=True):
        prefix = f"   +{f.score:<3} {f.rule_id}  {title:<{title_w}}  "
        detail = (
            f.detail if verbose else _truncate(f.detail, (style.width or 0) - len(prefix), style)
        )
        lines.append(
            f"   {style.bold(f'+{f.score:<3}')} {style.dim(f.rule_id)}  "
            f"{title:<{title_w}}  {style.dim(detail)}"
        )

    if verbose:
        lines += _verbose_lines(r, style)
    return "\n".join(lines)


def render_summary(batch: BatchScan, missing: int, seconds: float, style: Style) -> str:
    counts = batch.counts
    skipped = counts["unsupported"]
    total = batch.total
    parts = [f"{total} file{'s' if total != 1 else ''} in {seconds:.1f}s"]
    ja = style.lang == "ja"
    if ja:
        parts = [f"{total} 件（{seconds:.1f} 秒）"]
    for v in STATUSES:
        if counts.get(v):
            parts.append(style.verdict(f"{counts[v]} {label(v, style.lang)}", v))
    if batch.allowed:
        parts.append(style.dim(f"{batch.allowed} {label('allowed', style.lang)}"))
    if skipped:
        parts.append(
            style.dim(
                f"{skipped} 件をスキップ"
                if ja
                else f"{skipped} skipped (not PE/ELF/Mach-O/APK/IPA)"
            )
        )
    if missing:
        parts.append(
            style.verdict(
                f"{missing} 件が見つかりません" if ja else f"{missing} not found", "error"
            )
        )
    lines = [style.dim("─" * 60 if style.unicode else "-" * 60), f" {style.dot} ".join(parts)]
    packers = batch.packers
    if packers:
        times = "×" if style.unicode else "x"
        lines.append(
            label("Packers", style.lang).lower()
            + ": "
            + ", ".join(f"{p} {times}{n}" for p, n in packers.most_common())
        )
    flagged = counts.get("packed", 0) + counts.get("suspicious", 0)
    if flagged and ja:
        lines.append(
            style.dim("詳細は -v、HTML 出力は -f html -o report.html を指定してください。")
        )
    elif flagged:
        lines.append(
            style.dim(
                "tip: -v shows sections and details, -f html -o report.html "
                "writes a shareable report, --explain FRxxx describes a rule"
            )
        )
    return "\n".join(lines)
