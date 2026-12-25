"""Command-line interface and help text."""

import argparse
from dataclasses import replace
from pathlib import Path

from . import __version__
from .baseline import Baseline
from .config import (
    LANGUAGES,
    MAX_JOBS,
    OUTPUT_FORMATS,
    disabled_rules,
    load_config,
    load_rules,
)
from .report import PACKED, SUSPICIOUS
from .scan import ScanOptions

EPILOG = f"""\
verdicts:
  every rule that fires adds points (capped at 100)
  0-{SUSPICIOUS - 1} clean · {SUSPICIOUS}-{PACKED - 1} suspicious · {PACKED}-100 packed

exit status:
  0  scan finished
  1  a path was missing or a file could not be read
  2  --fail-score or --fail-on-new was triggered (takes precedence over 1)

examples:
  furoshiki suspicious.exe              scan one file
  furoshiki -r ~/Downloads --only-flagged
                                        show only packed / suspicious files
  furoshiki -r dist/ -f html -o report.html
                                        write a shareable HTML report
  furoshiki -r dist/ --fail-score 60    fail a CI job if anything looks packed
  furoshiki -r dist/ --baseline old.jsonl --fail-on-new
                                        fail only if something got worse
  furoshiki --explain FR002             what does a rule check?
"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="furoshiki",
        description="Static packer / obfuscation detector for PE, ELF, Mach-O, APK and IPA files. "
        "Reads files only; never executes them.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("paths", nargs="*", help="files or directories to scan")

    scan = ap.add_argument_group("scanning")
    scan.add_argument("--config", type=Path, help="trusted TOML settings file")
    scan.add_argument(
        "-r", "--recursive", action=argparse.BooleanOptionalAction, help="recurse into directories"
    )
    scan.add_argument("-j", "--jobs", type=int, help=f"parallel workers (1-{MAX_JOBS})")
    scan.add_argument("--exclude", action="append", default=[], help="exclude a glob (repeatable)")
    scan.add_argument("--rules", type=Path, help="trusted YAML rules file")
    scan.add_argument(
        "--disable",
        action="append",
        default=[],
        metavar="RULE",
        help="ignore a rule, e.g. FR051 (repeatable)",
    )
    scan.add_argument("--baseline", type=Path, help="compare with a previous JSON Lines report")
    scan.add_argument(
        "--archives",
        action=argparse.BooleanOptionalAction,
        help="scan ZIP and TAR members (one level)",
    )
    scan.add_argument(
        "--cache",
        action=argparse.BooleanOptionalAction,
        help="reuse reports by SHA-256 in a private local cache",
    )
    scan.add_argument("--cache-dir", type=Path, help="select and enable a trusted cache directory")
    scan.add_argument(
        "--entropy-map", action=argparse.BooleanOptionalAction, help="show a 64-bin entropy profile"
    )
    scan.add_argument("--web", action="store_true", help="serve the loopback upload UI")
    scan.add_argument("--port", type=int, default=8765, help="local UI port (default 8765)")
    scan.add_argument(
        "--only-flagged",
        action="store_true",
        help="hide clean files (the summary still counts them)",
    )
    scan.add_argument(
        "--fail-score",
        type=int,
        metavar="N",
        help="exit 2 if any file scores >= N (for CI / pipelines)",
    )
    scan.add_argument(
        "--fail-on-new",
        action="store_true",
        help="with --baseline: exit 2 only for flagged files that are new or score higher "
        "(combine with --fail-score to set the threshold)",
    )

    out = ap.add_argument_group("output")
    out.add_argument(
        "-f",
        "--format",
        choices=OUTPUT_FORMATS,
        help="text (default), json (JSON Lines), html, sarif or yara",
    )
    out.add_argument("--lang", choices=LANGUAGES, help="text and HTML language")
    out.add_argument(
        "--json",
        action="store_const",
        const="json",
        dest="format",
        help="shorthand for --format json",
    )
    out.add_argument("-o", "--output", metavar="FILE", help="write output to FILE")
    out.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="text: full details, sha256 and the section / segment table",
    )
    out.add_argument("-q", "--quiet", action="store_true", help="no progress line and no summary")
    out.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="colour and score bars (default: auto; NO_COLOR is honoured)",
    )
    out.add_argument(
        "--no-color",
        action="store_const",
        const="never",
        dest="color",
        help="same as --color never",
    )

    info = ap.add_argument_group("rules")
    info.add_argument("--list-rules", action="store_true", help="list every rule and exit")
    info.add_argument("--explain", metavar="RULE", help="describe one rule (e.g. FR002) and exit")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def parse_arguments(ap: argparse.ArgumentParser, argv: list[str]) -> argparse.Namespace:
    """Accept options between paths. Everything after ``--`` is a path."""
    # Split here because Python 3.10 mishandles "--" in parse_intermixed_args.
    split = argv.index("--") if "--" in argv else len(argv)
    args = ap.parse_intermixed_args(argv[:split])
    args.paths = [*args.paths, *argv[split + 1 :]]
    return args


def resolve_options(
    ap: argparse.ArgumentParser, args: argparse.Namespace
) -> tuple[ScanOptions, Baseline | None]:
    """Apply CLI overrides to explicit config, then fill missing defaults."""
    try:
        settings = load_config(args.config)
        policy = settings.policy
        if args.rules:
            policy = replace(policy, rules=load_rules(args.rules))
        if args.entropy_map is not None:
            policy = replace(policy, entropy_map=args.entropy_map)
        if args.disable:
            disable = disabled_rules([*policy.disable, *args.disable], policy)
            policy = replace(policy, disable=disable)
        baseline = Baseline(args.baseline) if args.baseline else None
    except (ValueError, OSError) as exc:
        ap.error(str(exc))
    for key in ("recursive", "jobs", "archives", "cache", "format", "lang"):
        if getattr(args, key) is None:
            setattr(args, key, getattr(settings, key))
    if not 1 <= args.jobs <= MAX_JOBS:
        ap.error(f"--jobs must be between 1 and {MAX_JOBS}")
    if args.fail_on_new and not baseline:
        ap.error("--fail-on-new needs --baseline")
    if not 0 <= args.port <= 65535:
        ap.error("invalid port")
    cache_dir = args.cache_dir or (Path.home() / ".cache" / "furoshiki" if args.cache else None)
    options = ScanOptions(policy, cache_dir, args.archives, settings.exclude + tuple(args.exclude))
    return options, baseline
