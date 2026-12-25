from __future__ import annotations

import argparse
import os
import shutil
import sys
import time
from collections.abc import Iterator
from contextlib import nullcontext
from pathlib import Path
from typing import TextIO

from .arguments import build_parser, parse_arguments, resolve_options
from .baseline import Baseline
from .config import DEFAULT_POLICY, Policy
from .formats import FORMAT_NAMES, SUPPORTED
from .output import DOCUMENT, render_document, render_line
from .output.labels import label
from .output.text import Style, render_summary
from .report import Report
from .scan import BatchScan, ScanOptions, collect_files, scan_paths

EXIT_OK, EXIT_ERROR, EXIT_FAIL_SCORE = 0, 1, 2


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


def list_rules(style: Style, policy: Policy = DEFAULT_POLICY) -> str:
    lines = []
    catalog = policy.catalog
    for fmt in FORMAT_NAMES:
        lines.append(style.bold(fmt.upper()))
        for r in catalog.values():
            if r.format == fmt:
                off = " (disabled)" if r.id in policy.disable else ""
                lines.append(f"  {style.dim(r.id)}  +{r.points:<3} {r.check}{off}")
        lines.append("")
    lines.append(style.dim("furoshiki --explain FRxxx for one rule"))
    return "\n".join(lines)


def explain(rule_id: str, style: Style, policy: Policy = DEFAULT_POLICY) -> tuple[str, bool]:
    catalog = policy.catalog
    r = catalog.get(rule_id.strip().upper())
    if r is None:
        close = [i for i in catalog if i.startswith(rule_id.strip().upper()[:4])]
        hint = f" (did you mean {', '.join(close[:5])}?)" if close else ""
        return f"furoshiki: unknown rule {rule_id!r}{hint}; see --list-rules", False
    return (f"{style.bold(r.id)}  {r.format.upper()}  +{r.points} points\n{r.check}", True)


def _serve_web(args: argparse.Namespace, options: ScanOptions) -> int:
    from .web import serve

    try:
        serve(args.port, options, args.lang)
    except OSError as exc:
        print(f"furoshiki: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


def _select_files(
    ap: argparse.ArgumentParser, args: argparse.Namespace, options: ScanOptions
) -> tuple[list[Path], list[str]]:
    """Collect inputs, keeping the report cache and the output file out of the scan."""
    files, missing = collect_files(args.paths, args.recursive, options.exclude)
    if options.cache_dir:
        root = options.cache_dir.resolve()
        if any(Path(raw).resolve().is_relative_to(root) for raw in args.paths):
            ap.error("use a separate directory for the scan cache")
        files = [p for p in files if not p.resolve().is_relative_to(root)]
    if args.output:
        target = Path(args.output).resolve()
        inputs = [Path(raw) for raw in args.paths] + [args.baseline, args.config, args.rules]
        if any(p and target == p.resolve() for p in inputs):
            ap.error("output must not overwrite an input file")
        if Path(args.output).is_symlink() or (target.exists() and target.stat().st_nlink > 1):
            ap.error("output must not be a link")
        if target.exists():
            files = [p for p in files if p.resolve() != target]
    return files, missing


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = parse_arguments(ap, sys.argv[1:] if argv is None else argv)
    options, baseline = resolve_options(ap, args)
    if args.web:
        if args.paths or args.output or baseline:
            ap.error("--web accepts uploads only")
        return _serve_web(args, options)

    out_style = make_style(use_color(args.color, sys.stdout), sys.stdout)
    out_style.lang = args.lang
    if args.list_rules:
        print(list_rules(out_style, options.policy))
        return EXIT_OK
    if args.explain:
        text, ok = explain(args.explain, out_style, options.policy)
        print(text, file=sys.stdout if ok else sys.stderr)
        return EXIT_OK if ok else EXIT_ERROR
    if not args.paths:
        ap.error("no files or directories given (try: furoshiki -r .)")

    files, missing = _select_files(ap, args, options)
    for m in missing:
        print(f"furoshiki: {m}: not found", file=sys.stderr)
    try:
        output = (
            open(args.output, "w", encoding="utf-8") if args.output else nullcontext(sys.stdout)
        )
    except OSError as exc:
        print(f"furoshiki: {exc}", file=sys.stderr)
        return EXIT_ERROR
    with output as out:
        style = Style(color=args.color == "always", lang=args.lang) if args.output else out_style
        batch = _run_scan(args, files, len(missing), out, style, options, baseline)

    if args.output and not args.quiet:
        analyzed = batch.total - batch.counts["unsupported"]
        print(
            f"furoshiki: wrote {args.output} ({batch.shown} of {analyzed} files)", file=sys.stderr
        )

    if _fails(args, batch, options.policy):
        return EXIT_FAIL_SCORE
    if missing or batch.counts["error"]:
        return EXIT_ERROR
    return EXIT_OK


def _fails(args: argparse.Namespace, batch: BatchScan, policy: Policy) -> bool:
    if args.fail_on_new:
        threshold = policy.suspicious if args.fail_score is None else args.fail_score
        return batch.max_new_score >= threshold
    return args.fail_score is not None and batch.max_score >= args.fail_score


def _shows_progress(args: argparse.Namespace, file_count: int) -> bool:
    """Skip the progress line when streamed text on the same terminal already shows it."""
    if args.quiet or not sys.stderr.isatty():
        return False
    streams_to_terminal = not args.output and sys.stdout.isatty() and args.format == "text"
    return not streams_to_terminal or file_count > 20


def _print_comparison(baseline: Baseline, lang: str, stream: TextIO) -> None:
    not_scanned = "未検出" if lang == "ja" else "NOT SCANNED"
    for path in sorted(baseline.previous):
        print(not_scanned, path, file=stream)
    if baseline.counts:
        summary = " · ".join(f"{n} {label(k, lang)}" for k, n in baseline.counts.items())
        print(summary, file=stream)


def _run_scan(
    args: argparse.Namespace,
    files: list[Path],
    missing: int,
    out: TextIO,
    style: Style,
    options: ScanOptions,
    baseline: Baseline | None,
) -> BatchScan:
    text_mode = args.format == "text"
    document = args.format in DOCUMENT
    progress = Progress(len(files), enabled=_shows_progress(args, len(files)))
    batch = BatchScan(only_flagged=args.only_flagged, baseline=baseline)
    reports: list[Report] = []
    started = time.monotonic()
    groups = scan_paths(files, options, args.jobs)
    try:
        for i, path in enumerate(files, 1):
            progress.update(i, path)
            for item in next(groups):
                report = batch.record(item)
                if report is None:
                    continue
                if document:
                    reports.append(report)
                else:
                    progress.clear()
                    print(
                        render_line(report, args.format, verbose=args.verbose, style=style),
                        file=out,
                        flush=True,
                    )
    finally:
        progress.clear()
        groups.close()

    single_file = len(args.paths) == 1 and len(files) == 1 and not Path(args.paths[0]).is_dir()
    if single_file and batch.counts["unsupported"]:
        print(
            f"furoshiki: {files[0]}: unsupported format (expected {SUPPORTED})",
            file=sys.stderr,
        )
    if document:
        out.write(render_document(reports, args.format, lang=args.lang, policy=options.policy))
    if baseline and not args.quiet:
        _print_comparison(baseline, args.lang, out if text_mode else sys.stderr)
    if text_mode and not args.quiet and batch.total and batch.total + missing > 1:
        print(render_summary(batch, missing, time.monotonic() - started, style), file=out)
    return batch


if __name__ == "__main__":
    raise SystemExit(main())
