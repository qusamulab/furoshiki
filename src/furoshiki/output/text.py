"""Human-readable terminal output (streamed, one report at a time)."""

from __future__ import annotations

from ..report import Report

COLORS = {"packed": "\033[31m", "suspicious": "\033[33m", "clean": "\033[32m"}
RESET = "\033[0m"


def fmt_value(v: object) -> str:
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, dict):
        return ",".join(f"{k}:{x}" for k, x in v.items()) or "-"
    return str(v)


def render(r: Report, color: bool = False, verbose: bool = False) -> str:
    if r.error:
        return f"[error] {r.path}: {r.error}"
    v = r.verdict.upper()
    if color:
        v = f"{COLORS[r.verdict]}{v}{RESET}"
    packers = f"  [{', '.join(r.packers)}]" if r.packers else ""
    lines = [f"{v:<10} {r.score:>3}/100  {r.path}{packers}"]
    for f in r.findings:
        lines.append(f"    +{f.score:<3} {f.rule_id} {f.title}: {f.detail}")
    if verbose:
        lines.append(f"    format={r.format}  sha256={r.sha256}")
        if r.details:
            lines.append("    " + "  ".join(f"{k}={fmt_value(v)}" for k, v in r.details.items()))
        if r.regions:
            lines.append("    sections:" if r.format == "pe" else "    segments:")
        for g in r.regions:
            lines.append(f"      {g.name or '<noname>':<10} {g.perms} raw=0x{g.raw_size:<8x} "
                         f"virt=0x{g.virtual_size:<8x} H={g.entropy:.2f}")
    return "\n".join(lines)
