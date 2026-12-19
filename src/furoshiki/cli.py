from __future__ import annotations

import argparse
import os
import shutil
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import TextIO

from . import __version__
from .analyzer import analyze_file
from .catalog import RULES
from .errors import UnsupportedFormatError
from .output import DOCUMENT, FORMATS, render_document, render_line
from .output.text import Style, render_summary
from .report import PACKED, SUSPICIOUS, Report

EXIT_OK, EXIT_ERROR, EXIT_FAIL_SCORE = 0, 1, 2

EPILOG = f"""\
verdicts:
  every rule that fires adds points (capped at 100)
  0-{SUSPICIOUS - 1} clean · {SUSPICIOUS}-{PACKED - 1} suspicious · {PACKED}-100 packed

exit status:
  0  scan finished
  1  a path was missing or a file could not be read
  2  --fail-score was reached (takes precedence over 1)

examples:
  furoshiki suspicious.exe              scan one file
  furoshiki -r ~/Downloads --only-flagged
                                        show only packed / suspicious files
  furoshiki -r dist/ -f html -o report.html
                                        write a shareable HTML report
  furoshiki -r dist/ --fail-score 60    fail a CI job if anything looks packed
  furoshiki --explain FR002             what does a rule check?
"""


def collect_files(paths: list[str], recursive: bool) -> tuple[list[Path], list[str]]:
    files: list[Path] = []
    missing: list[str] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            it = p.rglob("*") if recursive else p.iterdir()
            files.extend(sorted(x for x in it if x.is_file() and not x.is_symlink()))
        elif p.is_file():
            files.append(p)
        else:
            missing.append(raw)
    return files, missing


def iter_files(paths: list[str], recursive: bool) -> Iterator[Path]:
    """Backwards-compatible generator used by older callers."""
    files, missing = collect_files(paths, recursive)
    for m in missing:
        print(f"furoshiki: {m}: not found", file=sys.stderr)
    yield from files


class Progress:
    """Transient 'scanning 12/340' line on stderr; only when stderr is a terminal."""

    def __init__(self, total: int, enabled: bool):
        self.total = total
        self.enabled = enabled and total > 1
        self.width = shutil.get_terminal_size((80, 20)).columns

    def update(self, i: int, path: Path) -> None:
        if self.enabled:
            text = f"scanning {i}/{self.total}  {path}"
            sys.stderr.write("\r\033[K" + text[: self.width - 1])
            sys.stderr.flush()

    def clear(self) -> None:
        if self.enabled:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="furoshiki",
        description="Static packer / obfuscation detector for PE, ELF and APK files. "
                    "Reads files only; never executes them.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="files or directories to scan")

    scan = ap.add_argument_group("scanning")
    scan.add_argument("-r", "--recursive", action="store_true", help="recurse into directories")
    scan.add_argument("--only-flagged", action="store_true",
                      help="hide clean files (the summary still counts them)")
    scan.add_argument("--fail-score", type=int, metavar="N",
                      help="exit 2 if any file scores >= N (for CI / pipelines)")

    out = ap.add_argument_group("output")
    out.add_argument("-f", "--format", choices=FORMATS, default="text",
                     help="text (default), json (JSON Lines), html, sarif or yara")
    out.add_argument("--json", action="store_const", const="json", dest="format",
                     help="shorthand for --format json")
    out.add_argument("-o", "--output", metavar="FILE", help="write output to FILE")
    out.add_argument("-v", "--verbose", action="store_true",
                     help="text: full details, sha256 and the section / segment table")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="no progress line and no summary")
    out.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                     help="colour and score bars (default: auto; NO_COLOR is honoured)")
    out.add_argument("--no-color", action="store_const", const="never", dest="color",
                     help="same as --color never")

    info = ap.add_argument_group("rules")
    info.add_argument("--list-rules", action="store_true", help="list every rule and exit")
    info.add_argument("--explain", metavar="RULE", help="describe one rule (e.g. FR002) and exit")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def use_color(choice: str, stream: TextIO) -> bool:
    if choice == "always":
        return True
    if choice == "never" or os.environ.get("NO_COLOR"):
        return False
    return stream.isatty()


def make_style(color: bool, stream: TextIO) -> Style:
    enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
    width = shutil.get_terminal_size((100, 20)).columns if stream.isatty() else None
    return Style(color=color, unicode=enc.startswith("utf"), width=width)


def list_rules(style: Style) -> str:
    lines = []
    for fmt, label in (("pe", "PE"), ("elf", "ELF"), ("apk", "APK")):
        lines.append(style.bold(label))
        for r in RULES.values():
            if r.format == fmt:
                lines.append(f"  {style.dim(r.id)}  +{r.points:<3} {r.check}")
        lines.append("")
    lines.append(style.dim("furoshiki --explain FRxxx for one rule"))
    return "\n".join(lines)


def explain(rule_id: str, style: Style) -> tuple[str, bool]:
    r = RULES.get(rule_id.strip().upper())
    if r is None:
        close = [i for i in RULES if i.startswith(rule_id.strip().upper()[:4])]
        hint = f" (did you mean {', '.join(close[:5])}?)" if close else ""
        return f"furoshiki: unknown rule {rule_id!r}{hint}; see --list-rules", False
    return (f"{style.bold(r.id)}  {r.format.upper()}  +{r.points} points\n{r.check}", True)


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    out_style = make_style(use_color(args.color, sys.stdout), sys.stdout)

    if args.list_rules:
        print(list_rules(out_style))
        return EXIT_OK
    if args.explain:
        text, ok = explain(args.explain, out_style)
        print(text, file=sys.stdout if ok else sys.stderr)
        return EXIT_OK if ok else EXIT_ERROR
    if not args.paths:
        ap.error("no files or directories given (try: furoshiki -r .)")

    files, missing = collect_files(args.paths, args.recursive)
    for m in missing:
        print(f"furoshiki: {m}: not found", file=sys.stderr)
    single_file = len(args.paths) == 1 and len(files) == 1 and not Path(args.paths[0]).is_dir()

    to_file = bool(args.output)
    out = open(args.output, "w", encoding="utf-8") if to_file else sys.stdout
    style = out_style if not to_file else Style(color=args.color == "always")
    text_mode = args.format == "text"
    progress = Progress(len(files), enabled=not args.quiet and sys.stderr.isatty()
                        and (to_file or not sys.stdout.isatty() or not text_mode
                             or len(files) > 20))

    started = time.monotonic()
    worst, skipped, read_errors = 0, 0, 0
    shown: list[Report] = []
    seen: list[Report] = []
    try:
        for i, path in enumerate(files, 1):
            progress.update(i, path)
            try:
                report = analyze_file(path)
            except UnsupportedFormatError:
                skipped += 1
                if single_file:
                    progress.clear()
                    print(f"furoshiki: {path}: unsupported format (expected PE, ELF or APK)",
                          file=sys.stderr)
                continue
            except (OSError, ValueError) as e:
                read_errors += 1
                report = Report(str(path), "unknown", "", 0, "error", [], [], error=str(e))

            seen.append(report)
            worst = max(worst, report.score)
            if args.only_flagged and report.verdict == "clean":
                continue
            shown.append(report)
            if args.format not in DOCUMENT:
                progress.clear()
                if text_mode:
                    print(render_line(report, "text", verbose=args.verbose, style=style),
                          file=out)
                else:
                    print(render_line(report, args.format), file=out)
                out.flush()
        progress.clear()
        if args.format in DOCUMENT:
            out.write(render_document(shown, args.format))
        if text_mode and not args.quiet and files and len(files) + len(missing) > 1:
            print(render_summary(seen, skipped, len(missing), time.monotonic() - started,
                                 style), file=out)
    finally:
        progress.clear()
        if to_file:
            out.close()

    if to_file and not args.quiet:
        print(f"furoshiki: wrote {args.output} ({len(shown)} of {len(seen)} files)",
              file=sys.stderr)

    if args.fail_score is not None and worst >= args.fail_score:
        return EXIT_FAIL_SCORE
    if missing or read_errors:
        return EXIT_ERROR
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
