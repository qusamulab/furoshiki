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
from dataclasses import asdict
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from . import __version__
from .analyzer import analyze_file
from .catalog import RULES
from .errors import UnsupportedFormatError
from .output import yara
from .report import Report

MAX_FILES_LIMIT = 2000
READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False,
                            idempotent_hint=True, open_world_hint=False)

INSTRUCTIONS = """\
furoshiki statically detects packers and obfuscators in Windows PE, Linux ELF
and Android APK files. It only reads files and never executes them.

Scores add up to 100: 0-29 clean, 30-59 suspicious, 60+ packed. Packing is
common in malware but also used by legitimate software, so treat a high score
as "needs a closer look", not as proof of malice. Use explain_rule to see
what a finding means, and generate_yara to hunt for related samples.
"""


def create_server(roots: list[Path] | None = None) -> MCPServer:
    allowed = [r.resolve() for r in (roots or [Path.cwd()])]
    server = MCPServer("furoshiki", version=__version__, instructions=INSTRUCTIONS)

    def resolve(path: str) -> Path:
        p = Path(path).expanduser()
        if not p.is_absolute():
            p = allowed[0] / p
        p = p.resolve()
        if not any(p == r or p.is_relative_to(r) for r in allowed):
            raise ToolError(f"{path}: outside the allowed roots "
                            f"({', '.join(str(r) for r in allowed)})")
        if not p.exists():
            raise ToolError(f"{path}: not found")
        return p

    def report_dict(r: Report, include_regions: bool = True) -> dict:
        d = r.to_dict()
        if not include_regions:
            d.pop("regions", None)
        return d

    def scan_one(p: Path) -> Report:
        try:
            return analyze_file(p)
        except UnsupportedFormatError as e:
            raise ToolError(f"{p}: unsupported format (expected PE, ELF or APK)") from e
        except (OSError, ValueError) as e:
            raise ToolError(f"{p}: {e}") from e

    @server.tool(annotations=READ_ONLY)
    def scan_file(path: str) -> dict:
        """Scan one PE, ELF or APK file for packers / obfuscation.

        Returns score (0-100), verdict (clean / suspicious / packed), identified
        packers, every finding with its points, per-section / segment entropy
        and format-specific details (imphash, Rich header, DEX classes, ...).
        """
        p = resolve(path)
        if not p.is_file():
            raise ToolError(f"{path}: not a file")
        return report_dict(scan_one(p))

    @server.tool(annotations=READ_ONLY)
    def scan_directory(path: str, recursive: bool = False, only_flagged: bool = True,
                       max_files: int = 200) -> dict:
        """Scan every PE / ELF / APK file in a directory.

        Unsupported files are skipped. By default only suspicious / packed
        files are returned (set only_flagged=false for all). max_files caps
        how many files are read (hard limit 2000).
        """
        root = resolve(path)
        if not root.is_dir():
            raise ToolError(f"{path}: not a directory")
        limit = max(1, min(max_files, MAX_FILES_LIMIT))
        it = root.rglob("*") if recursive else root.iterdir()
        counts = {"packed": 0, "suspicious": 0, "clean": 0, "error": 0, "unsupported": 0}
        reports: list[dict] = []
        read = 0
        truncated = False
        for p in sorted(x for x in it if x.is_file() and not x.is_symlink()):
            if read >= limit:
                truncated = True
                break
            read += 1
            try:
                r = analyze_file(p)
            except UnsupportedFormatError:
                counts["unsupported"] += 1
                continue
            except (OSError, ValueError) as e:
                counts["error"] += 1
                reports.append({"path": str(p), "error": str(e)})
                continue
            counts[r.verdict] += 1
            if not only_flagged or r.verdict != "clean":
                reports.append(report_dict(r, include_regions=False))
        reports.sort(key=lambda d: -d.get("score", 0))
        return {"directory": str(root), "files_read": read, "truncated": truncated,
                "counts": counts, "reports": reports}

    @server.tool(annotations=READ_ONLY)
    def list_rules(format: str | None = None) -> dict:
        """List furoshiki's detection rules (id, format, points, check).

        format: optional filter, one of "pe", "elf", "apk".
        """
        if format not in (None, "pe", "elf", "apk"):
            raise ToolError("format must be one of: pe, elf, apk")
        return {"rules": [asdict(r) for r in RULES.values() if format in (None, r.format)]}

    @server.tool(annotations=READ_ONLY)
    def explain_rule(rule_id: str) -> dict:
        """Explain one rule, e.g. "FR002": what it checks and how many points it adds."""
        info = RULES.get(rule_id.strip().upper())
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
    ap = argparse.ArgumentParser(prog="furoshiki-mcp",
                                 description="furoshiki MCP server (stdio transport)")
    ap.add_argument("--root", action="append", type=Path, metavar="DIR",
                    help="directory the tools may read (repeatable; default: current directory)")
    args = ap.parse_args(argv)
    for r in args.root or []:
        if not r.is_dir():
            ap.error(f"--root {r}: not a directory")
    create_server(args.root).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
