from __future__ import annotations

import argparse
import sys
from collections.abc import Iterator
from pathlib import Path

from . import __version__
from .analyzer import analyze_file
from .errors import UnsupportedFormatError
from .output import DOCUMENT, FORMATS, render_document, render_line
from .report import Report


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


def scan(paths: list[str], recursive: bool, quiet_unsupported: bool) -> Iterator[Report]:
    for path in iter_files(paths, recursive):
        try:
            yield analyze_file(path)
        except UnsupportedFormatError:
            if not quiet_unsupported:
                print(f"furoshiki: {path}: unsupported format (expected PE, ELF or APK)",
                      file=sys.stderr)
        except (OSError, ValueError) as e:
            yield Report(str(path), "unknown", "", 0, "error", [], [], error=str(e))


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="furoshiki",
        description="Static packer/obfuscation detector for PE, ELF and APK files. "
                    "Reads files only; never executes them.")
    ap.add_argument("paths", nargs="+", help="files or directories")
    ap.add_argument("-r", "--recursive", action="store_true", help="recurse into directories")
    ap.add_argument("-f", "--format", choices=FORMATS, default="text",
                    help="output format (default: text)")
    ap.add_argument("--json", action="store_const", const="json", dest="format",
                    help="shorthand for --format json (JSON Lines)")
    ap.add_argument("-o", "--output", metavar="FILE", help="write output to FILE")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="show details and section / segment table (text format)")
    ap.add_argument("--only-flagged", action="store_true", help="hide clean files")
    ap.add_argument("--fail-score", type=int, metavar="N",
                    help="exit 2 if any file scores >= N (for CI / pipelines)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    single_file = len(args.paths) == 1 and Path(args.paths[0]).is_file()
    out = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
    color = out is sys.stdout and sys.stdout.isatty() and not args.no_color

    worst = 0
    collected: list[Report] = []
    try:
        for report in scan(args.paths, args.recursive, quiet_unsupported=not single_file):
            worst = max(worst, report.score)
            if args.only_flagged and report.verdict == "clean":
                continue
            if args.format in DOCUMENT:
                collected.append(report)
            else:
                print(render_line(report, args.format, color, args.verbose), file=out)
        if args.format in DOCUMENT:
            out.write(render_document(collected, args.format))
    finally:
        if out is not sys.stdout:
            out.close()

    if args.fail_score is not None and worst >= args.fail_score:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
