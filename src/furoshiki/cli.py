from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from pathlib import Path

from . import __version__
from .analyzer import analyze_file
from .model import Report
from .errors import UnsupportedFormatError

COLORS = {"packed": "\033[31m", "suspicious": "\033[33m", "clean": "\033[32m"}
RESET = "\033[0m"


def iter_files(paths: list[str], recursive: bool) -> Iterator[Path]:
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            it = p.rglob("*") if recursive else p.iterdir()
            yield from sorted(x for x in it if x.is_file() and not x.is_symlink())
        elif p.is_file():
            yield p
        else:
            print(f"furoshiki: {raw}: not found", file=sys.stderr)


def render_text(r: Report, color: bool, verbose: bool) -> str:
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
        if r.format == "pe":
            rich = {None: "absent", True: "valid", False: "MISMATCH"}[r.rich_valid]
            lines.append(f"    imphash={r.imphash or '-'}  rich={rich}  "
                         f".NET={'yes' if r.is_dotnet else 'no'}")
        else:
            lines.append("    " + "  ".join(f"{k}={v}" for k, v in r.details.items()))
        if r.sections:
            lines.append("    sections:" if r.format == "pe" else "    segments:")
        for s in r.sections:
            flags = ("R" if s.characteristics & 0x40000000 else "-") + \
                    ("W" if s.writable else "-") + ("X" if s.executable else "-")
            lines.append(f"      {s.name or '<noname>':<10} {flags} raw=0x{s.raw_size:<8x} "
                         f"virt=0x{s.virtual_size:<8x} H={s.entropy:.2f}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="furoshiki",
        description="Static packer/obfuscation detector for PE, ELF and APK files. "
                    "Reads files only; never executes them.")
    ap.add_argument("paths", nargs="+", help="files or directories")
    ap.add_argument("-r", "--recursive", action="store_true", help="recurse into directories")
    ap.add_argument("--json", action="store_true", help="JSON Lines output")
    ap.add_argument("-v", "--verbose", action="store_true", help="show section table")
    ap.add_argument("--only-flagged", action="store_true", help="hide clean files")
    ap.add_argument("--fail-score", type=int, metavar="N",
                    help="exit 2 if any file scores >= N (for CI / pipelines)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    color = sys.stdout.isatty() and not args.no_color
    worst = 0
    for path in iter_files(args.paths, args.recursive):
        try:
            report = analyze_file(path)
        except UnsupportedFormatError:
            if len(args.paths) == 1 and Path(args.paths[0]).is_file():
                print(f"furoshiki: {path}: unsupported format (expected PE, ELF or APK)", file=sys.stderr)
            continue  # silently skip unsupported files when scanning directories
        except (OSError, ValueError) as e:
            report = Report(str(path), "", 0, "error", [], [], error=str(e))

        worst = max(worst, report.score)
        if args.only_flagged and report.verdict == "clean":
            continue
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False))
        else:
            print(render_text(report, color, args.verbose))

    if args.fail_score is not None and worst >= args.fail_score:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
