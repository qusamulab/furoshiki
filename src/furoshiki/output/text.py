"""Human-readable terminal output.

Layout (colour and bars only when writing to a terminal):

    PACKED      100 ██████████  pe/cli-64.upx.exe  · PE 64-bit · UPX
       +45  FR002  Entry point matches packer stub  UPX pattern: 53 56 57 ...
       +40  FR001  Known packer section name        UPX section(s): UPX0, UPX1

Non-terminal output (pipes, files) keeps every detail untruncated so it
stays greppable.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from ..report import Report

VERDICT_COLOR = {"packed": "31", "suspicious": "33", "clean": "32", "error": "35"}


@dataclass
class Style:
    color: bool = False
    unicode: bool = True
    width: int | None = None  # truncate finding details to this width (terminal only)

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
    if isinstance(v, dict):
        return ",".join(f"{k}:{x}" for k, x in v.items()) or "-"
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
    return r.format.upper()


def _truncate(text: str, room: int, style: Style) -> str:
    if style.width is None or room <= 8 or len(text) <= room:
        return text
    return text[: room - 1] + ("…" if style.unicode else "~")


def render(r: Report, color: bool = False, verbose: bool = False,
           style: Style | None = None) -> str:
    style = style or Style(color=color)
    if r.error:
        return f"{style.verdict('ERROR', 'error'):<10}       {r.path}\n   {style.dim(r.error)}"

    label = style.verdict(f"{r.verdict.upper():<10}", r.verdict)
    meta = [kind(r)] + ([", ".join(r.packers)] if r.packers else [])
    head = (f"{label} {r.score:>3}{style.bar(r.score, r.verdict)}  {style.bold(r.path)}  "
            + style.dim(f"{style.dot} " + f" {style.dot} ".join(meta)))
    lines = [head]

    title_w = max((len(f.title) for f in r.findings), default=0)
    for f in r.findings:
        prefix = f"   +{f.score:<3} {f.rule_id}  {f.title:<{title_w}}  "
        detail = f.detail if verbose else _truncate(
            f.detail, (style.width or 0) - len(prefix), style)
        lines.append(f"   {style.bold(f'+{f.score:<3}')} {style.dim(f.rule_id)}  "
                     f"{f.title:<{title_w}}  {style.dim(detail)}")

    if verbose:
        lines.append(style.dim(f"   sha256 {r.sha256}"))
        if r.details:
            lines.append(style.dim("   " + "  ".join(f"{k}={fmt_value(v)}"
                                                    for k, v in r.details.items())))
        if r.regions:
            lines.append(style.dim("   " + ("sections" if r.format == "pe" else "segments")))
        for g in r.regions:
            ent = f"{g.entropy:.2f}"
            if g.entropy >= 7.2:
                ent = style.verdict(ent, "packed")
            lines.append(f"     {g.name or '<noname>':<10} {g.perms}  raw 0x{g.raw_size:<8x} "
                         f"virt 0x{g.virtual_size:<8x} entropy {ent}")
    return "\n".join(lines)


def render_summary(reports: list[Report], skipped: int, missing: int, seconds: float,
                   style: Style) -> str:
    counts = Counter("error" if r.error else r.verdict for r in reports)
    total = len(reports) + skipped
    parts = [f"{total} file{'s' if total != 1 else ''} in {seconds:.1f}s"]
    for v in ("packed", "suspicious", "clean", "error"):
        if counts.get(v):
            parts.append(style.verdict(f"{counts[v]} {v}", v))
    if skipped:
        parts.append(style.dim(f"{skipped} skipped (not PE/ELF/APK)"))
    if missing:
        parts.append(style.verdict(f"{missing} not found", "error"))
    lines = [style.dim("─" * 60 if style.unicode else "-" * 60),
             f" {style.dot} ".join(parts)]
    packers = Counter(p for r in reports for p in r.packers)
    if packers:
        times = "×" if style.unicode else "x"
        lines.append("packers: " + ", ".join(f"{p} {times}{n}" for p, n in packers.most_common()))
    flagged = counts.get("packed", 0) + counts.get("suspicious", 0)
    if flagged:
        lines.append(style.dim("tip: -v shows sections and details, -f html -o report.html "
                               "writes a shareable report, --explain FRxxx describes a rule"))
    return "\n".join(lines)
