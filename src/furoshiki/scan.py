"""Directory discovery and incremental batch analysis shared by the CLI and MCP."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .analyzer import analyze_file
from .errors import UnsupportedFormatError
from .report import Report


def directory_files(root: Path, recursive: bool) -> Iterator[Path]:
    """Visit files in path order without following links or sorting the whole tree."""

    def children(directory: Path) -> list[Path]:
        try:
            return sorted(directory.iterdir(), reverse=True)
        except PermissionError:
            if recursive:
                return []  # Like Path.rglob, skip unreadable subtrees.
            raise

    # Reverse each directory so the next path in lexical order is on top.
    pending = children(root)
    while pending:
        path = pending.pop()
        if path.is_symlink():
            continue
        if path.is_file():
            yield path
        elif recursive and path.is_dir():
            pending.extend(children(path))


def collect_files(paths: list[str], recursive: bool) -> tuple[list[Path], list[str]]:
    """Keep explicit arguments in order, including explicitly named file links."""
    files: list[Path] = []
    missing: list[str] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(directory_files(path, recursive))
        elif path.is_file():
            files.append(path)
        else:
            missing.append(raw)
    return files, missing


@dataclass
class BatchScan:
    """Count every input before filtering, without retaining individual reports."""

    only_flagged: bool = False
    counts: Counter[str] = field(default_factory=Counter, init=False)
    packers: Counter[str] = field(default_factory=Counter, init=False)
    max_score: int = field(default=0, init=False)
    shown: int = field(default=0, init=False)

    @property
    def total(self) -> int:
        return self.counts.total()

    def scan(self, path: Path) -> Report | None:
        try:
            report = analyze_file(path)
        except UnsupportedFormatError:
            self.counts["unsupported"] += 1
            return None
        except (OSError, ValueError) as exc:
            report = Report(path=str(path), format="unknown", sha256="", score=0,
                            verdict="error", packers=[], findings=[], error=str(exc))

        self.counts[report.verdict] += 1
        self.packers.update(report.packers)
        self.max_score = max(self.max_score, report.score)
        if self.only_flagged and report.verdict == "clean":
            return None
        self.shown += 1
        return report
