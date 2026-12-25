"""MCP server: lets an AI assistant scan files with furoshiki.

Run ``furoshiki-mcp`` (stdio transport). Install with the ``mcp`` extra:
``pip install 'furoshiki[mcp]'``.

Safety:
* Every tool is read-only. Files are parsed, never executed.
* Paths must live under an allowed root (``--root``, repeatable; default:
  the directory the server was started in). Symlinks are resolved first,
  so they cannot escape a root.
* Directory scans are capped (``max_files``) so one call cannot walk a
  whole disk.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass, replace
from itertools import islice
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from . import __version__
from . import archives as archive_reader
from .analyzer import analyze_file, read_file
from .baseline import compare_reports
from .config import Policy, Settings, load_config
from .errors import UnsupportedFormatError
from .formats import FORMAT_NAMES, SUPPORTED, detect
from .output import yara
from .report import STATUSES, Report
from .scan import BatchScan, ScanOptions, directory_files, scan_data, scan_paths

MAX_FILES_LIMIT = 2000
READ_ONLY = ToolAnnotations(
    read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
)

INSTRUCTIONS = """\
furoshiki statically detects packers and obfuscators in PE, ELF, Mach-O,
APK and IPA files. It only reads files and never executes them.

Scores add up to 100: 0-{last_clean} clean, {suspicious}-{last_suspicious} suspicious,
{packed}+ packed. Packing is common in malware but also used by legitimate
software, so treat a high score as "needs a closer look", not as proof of malice.
Use explain_rule to see what a finding means, compare_scans to see what changed
between two builds, and generate_yara to hunt for related samples.
"""


def _summary(report: Report) -> dict:
    """A directory result: the full report without its region table."""
    if report.error:
        return {"path": report.path, "error": report.error}
    d = report.to_dict()
    del d["regions"]
    return d


@dataclass
class _Tree:
    batch: BatchScan
    reports: list[Report]
    read: int
    truncated: bool

    @property
    def counts(self) -> dict[str, int]:
        return {status: self.batch.counts[status] for status in (*STATUSES, "unsupported")}


def _scan_tree(
    root: Path, recursive: bool, only_flagged: bool, limit: int, settings: Settings
) -> _Tree:
    """Scan until ``limit`` input files are read or ``limit`` results are counted."""
    # Look one file past the limit to learn whether anything was left out.
    files = list(islice(directory_files(root, recursive, settings.exclude), limit + 1))
    truncated = len(files) > limit
    options = ScanOptions(settings.policy, archives=settings.archives, exclude=settings.exclude)
    batch = BatchScan(only_flagged=only_flagged)
    reports: list[Report] = []
    read = 0
    for group in scan_paths(files[:limit], options, settings.jobs):
        read += 1
        room = limit - batch.total
        reports += [r for r in map(batch.record, group[:room]) if r]
        truncated |= len(group) > room
        if batch.total >= limit:
            truncated |= read < len(files)
            break
    return _Tree(batch, reports, read, truncated)


def _relative(label: str, root: Path) -> str:
    """Path below ``root``, keeping any ``!/member`` suffix."""
    return label.removeprefix(str(root)).lstrip("/\\")


def _ranked(reports: list[Report]) -> list[dict]:
    return [_summary(r) for r in sorted(reports, key=lambda r: -r.score)]


def create_server(roots: list[Path] | None = None, settings: Settings | None = None) -> MCPServer:
    settings = settings or Settings()
    policy = settings.policy
    catalog = policy.catalog
    instructions = INSTRUCTIONS.format(
        last_clean=policy.suspicious - 1,
        suspicious=policy.suspicious,
        last_suspicious=policy.packed - 1,
        packed=policy.packed,
    )
    allowed = [r.resolve() for r in (roots or [Path.cwd()])]
    server = MCPServer("furoshiki", version=__version__, instructions=instructions)

    def resolve(path: str) -> Path:
        p = Path(path).expanduser()
        if not p.is_absolute():
            p = allowed[0] / p
        p = p.resolve()
        if not any(p == r or p.is_relative_to(r) for r in allowed):
            raise ToolError(
                f"{path}: outside the allowed roots ({', '.join(str(r) for r in allowed)})"
            )
        if not p.exists():
            raise ToolError(f"{path}: not found")
        return p

    def active_policy(entropy_map: bool | None) -> Policy:
        return policy if entropy_map is None else replace(policy, entropy_map=entropy_map)

    def scan_members(p: Path, entropy_map: bool | None) -> dict | None:
        """Reports for an archive, or None if the file should be analyzed as a whole."""
        options = ScanOptions(active_policy(entropy_map), archives=True, exclude=settings.exclude)
        try:
            data = read_file(p)
            if detect(data) or not archive_reader.is_archive(data, p.name):
                return None
            reports = scan_data(data, str(p), options)
        except (OSError, ValueError) as e:
            raise ToolError(f"{p}: {e}") from e
        counts = Counter(r.verdict for r in reports)
        return {
            "archive": str(p),
            "counts": {status: counts[status] for status in STATUSES},
            "reports": _ranked(reports),
        }

    def scan_one(p: Path, entropy_map: bool | None = None) -> Report:
        try:
            return analyze_file(p, policy=active_policy(entropy_map))
        except UnsupportedFormatError as e:
            raise ToolError(f"{p}: unsupported format (expected {SUPPORTED})") from e
        except (OSError, ValueError) as e:
            raise ToolError(f"{p}: {e}") from e

    @server.tool(annotations=READ_ONLY)
    def scan_file(path: str, entropy_map: bool | None = None, archives: bool | None = None) -> dict:
        """Scan one PE, ELF, Mach-O, APK or IPA file for packers / obfuscation.

        Set entropy_map=true for the byte distribution across the file.
        Returns score (0-100), verdict (clean / suspicious / packed), identified
        packers, every finding with its points, per-section / segment entropy
        and format-specific details (imphash, Rich header, DEX classes, ...).
        details.bundler names a recognized installer or application bundler,
        which often explains high entropy but does not prove the file is safe.

        Set archives=true to look inside a ZIP, TAR or gzip TAR (one level, in
        memory). The result then has counts and one report per member instead.
        """
        p = resolve(path)
        if not p.is_file():
            raise ToolError(f"{path}: not a file")
        if settings.archives if archives is None else archives:
            members = scan_members(p, entropy_map)
            if members is not None:
                return members
        return scan_one(p, entropy_map).to_dict()

    @server.tool(annotations=READ_ONLY)
    def scan_directory(
        path: str, recursive: bool | None = None, only_flagged: bool = True, max_files: int = 200
    ) -> dict:
        """Scan every PE / ELF / Mach-O / APK / IPA file in a directory.

        Unsupported files are skipped. By default only suspicious / packed
        files that are not on the allow list are returned (set
        only_flagged=false for all). max_files caps
        how many files are read (hard limit 2000).
        """
        root = resolve(path)
        if not root.is_dir():
            raise ToolError(f"{path}: not a directory")
        limit = max(1, min(max_files, MAX_FILES_LIMIT))
        recurse = settings.recursive if recursive is None else recursive
        tree = _scan_tree(root, recurse, only_flagged, limit, settings)
        return {
            "directory": str(root),
            "files_read": tree.read,
            "truncated": tree.truncated,
            "counts": tree.counts,
            "allowed": tree.batch.allowed,
            "reports": _ranked(tree.reports),
        }

    @server.tool(annotations=READ_ONLY)
    def compare_scans(
        before: str, after: str, recursive: bool = True, max_files: int = 200
    ) -> dict:
        """Compare two builds: two files, or two directories matched by relative path.

        Returns counts per status and every difference, largest score increase
        first. Status is new, removed, resolved (flagged before, clean now) or
        changed (score, verdict or content differs). Unchanged files are only
        counted. max_files applies to each directory (hard limit 2000). If
        truncated is true, new and removed files may be wrong; raise max_files.
        """
        old, new = resolve(before), resolve(after)
        if old.is_dir() != new.is_dir():
            raise ToolError("before and after must both be files or both be directories")
        if old.is_dir():
            limit = max(1, min(max_files, MAX_FILES_LIMIT))
            trees = [_scan_tree(p, recursive, False, limit, settings) for p in (old, new)]
            sides = [
                {_relative(r.path, root): r for r in tree.reports}
                for root, tree in zip((old, new), trees, strict=True)
            ]
            truncated = any(tree.truncated for tree in trees)
        else:
            sides = [{new.name: scan_one(p)} for p in (old, new)]
            truncated = False
        return {
            "before": str(old),
            "after": str(new),
            "truncated": truncated,
            **compare_reports(*sides),
        }

    @server.tool(annotations=READ_ONLY)
    def list_rules(format: str | None = None) -> dict:
        """List furoshiki's detection rules (id, format, points, check).

        format: optional filter, one of "pe", "elf", "macho", "apk", "ipa".
        """
        if format is not None and format not in FORMAT_NAMES:
            raise ToolError(f"format must be one of: {', '.join(FORMAT_NAMES)}")
        return {
            "rules": [
                asdict(r) | ({"disabled": True} if r.id in policy.disable else {})
                for r in catalog.values()
                if format in (None, r.format)
            ]
        }

    @server.tool(annotations=READ_ONLY)
    def explain_rule(rule_id: str) -> dict:
        """Explain one rule, e.g. "FR002": what it checks and how many points it adds."""
        info = catalog.get(rule_id.strip().upper())
        if info is None:
            raise ToolError(f"unknown rule {rule_id!r}; use list_rules to see all ids")
        return asdict(info)

    @server.tool(annotations=READ_ONLY)
    def generate_yara(paths: list[str], include_clean: bool = False) -> str:
        """Generate YARA hunting rules from files (one rule per flagged file).

        Each rule matches the exact file or files sharing its packer shape
        (entry-point bytes with variable operands wildcarded, plus imphash /
        section names for PE or program header count for ELF).
        """
        if not paths:
            raise ToolError("paths must not be empty")
        reports = []
        for raw in paths[:MAX_FILES_LIMIT]:
            p = resolve(raw)
            if p.is_file():
                reports.append(scan_one(p))
        return yara.render(reports, include_clean=include_clean)

    return server


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="furoshiki-mcp", description="furoshiki MCP server (stdio transport)"
    )
    ap.add_argument(
        "--root",
        action="append",
        type=Path,
        metavar="DIR",
        help="directory the tools may read (repeatable; default: current directory)",
    )
    ap.add_argument("--config", type=Path, help="trusted TOML settings (cache disabled)")
    args = ap.parse_args(argv)
    try:
        settings = load_config(args.config)
    except (OSError, ValueError) as exc:
        ap.error(str(exc))
    for r in args.root or []:
        if not r.is_dir():
            ap.error(f"--root {r}: not a directory")
    create_server(args.root, settings).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
