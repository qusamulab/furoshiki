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
from dataclasses import asdict, replace
from itertools import islice
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from . import __version__
from .analyzer import analyze_file
from .config import Settings, load_config
from .errors import UnsupportedFormatError
from .formats import FORMAT_NAMES
from .output import yara
from .report import STATUSES, Report
from .scan import BatchScan, ScanOptions, directory_files, scan_paths

MAX_FILES_LIMIT = 2000
READ_ONLY = ToolAnnotations(
    read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
)

INSTRUCTIONS = """\
furoshiki statically detects packers and obfuscators in PE, ELF, Mach-O
and APK files. It only reads files and never executes them.

Scores add up to 100: 0-{last_clean} clean, {suspicious}-{last_suspicious} suspicious,
{packed}+ packed. Packing is common in malware but also used by legitimate
software, so treat a high score as "needs a closer look", not as proof of malice.
Use explain_rule to see what a finding means, and generate_yara to hunt for
related samples.
"""


def _summary(report: Report) -> dict:
    """A directory result: the full report without its region table."""
    if report.error:
        return {"path": report.path, "error": report.error}
    d = report.to_dict()
    del d["regions"]
    return d


def _scan_tree(
    root: Path, recursive: bool, only_flagged: bool, limit: int, settings: Settings
) -> dict:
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
    reports.sort(key=lambda r: -r.score)
    return {
        "files_read": read,
        "truncated": truncated,
        "counts": {status: batch.counts[status] for status in (*STATUSES, "unsupported")},
        "allowed": batch.allowed,
        "reports": [_summary(r) for r in reports],
    }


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

    def scan_one(p: Path, entropy_map: bool | None = None) -> Report:
        try:
            active = policy if entropy_map is None else replace(policy, entropy_map=entropy_map)
            return analyze_file(p, policy=active)
        except UnsupportedFormatError as e:
            raise ToolError(f"{p}: unsupported format (expected PE, ELF, Mach-O or APK)") from e
        except (OSError, ValueError) as e:
            raise ToolError(f"{p}: {e}") from e

    @server.tool(annotations=READ_ONLY)
    def scan_file(path: str, entropy_map: bool | None = None) -> dict:
        """Scan one PE, ELF, Mach-O or APK file for packers / obfuscation.

        Set entropy_map=true for the byte distribution across the file.
        Returns score (0-100), verdict (clean / suspicious / packed), identified
        packers, every finding with its points, per-section / segment entropy
        and format-specific details (imphash, Rich header, DEX classes, ...).
        details.bundler names a recognized installer or application bundler,
        which often explains high entropy but does not prove the file is safe.
        """
        p = resolve(path)
        if not p.is_file():
            raise ToolError(f"{path}: not a file")
        return scan_one(p, entropy_map).to_dict()

    @server.tool(annotations=READ_ONLY)
    def scan_directory(
        path: str, recursive: bool | None = None, only_flagged: bool = True, max_files: int = 200
    ) -> dict:
        """Scan every PE / ELF / Mach-O / APK file in a directory.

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
        return {"directory": str(root), **_scan_tree(root, recurse, only_flagged, limit, settings)}

    @server.tool(annotations=READ_ONLY)
    def list_rules(format: str | None = None) -> dict:
        """List furoshiki's detection rules (id, format, points, check).

        format: optional filter, one of "pe", "elf", "macho", "apk".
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
