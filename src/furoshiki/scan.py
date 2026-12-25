"""Directory discovery and incremental batch analysis shared by the CLI and MCP."""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from . import archives
from .analyzer import analyze_bytes, analyze_file, read_file
from .baseline import Baseline
from .config import DEFAULT_POLICY, Policy
from .errors import UnsupportedFormatError
from .report import Report


def excluded(name: str, patterns: tuple[str, ...]) -> bool:
    return any(
        fnmatchcase(name, pat)
        or fnmatchcase(name.split("/")[-1], pat)
        or (pat.endswith("/**") and name == pat[:-3])
        for pat in patterns
    )


def directory_files(root: Path, recursive: bool, exclude: tuple[str, ...] = ()) -> Iterator[Path]:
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
        if path.is_symlink() or (exclude and excluded(path.relative_to(root).as_posix(), exclude)):
            continue
        if path.is_file():
            yield path
        elif recursive and path.is_dir():
            pending.extend(children(path))


def collect_files(
    paths: list[str], recursive: bool, exclude: tuple[str, ...] = ()
) -> tuple[list[Path], list[str]]:
    """Keep explicit arguments in order, including explicitly named file links."""
    files: list[Path] = []
    missing: list[str] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(directory_files(path, recursive, exclude))
        elif path.is_file():
            if not excluded(path.as_posix(), exclude):
                files.append(path)
        else:
            missing.append(raw)
    return files, missing


@dataclass(frozen=True)
class ScanOptions:
    policy: Policy = DEFAULT_POLICY
    cache_dir: Path | None = None
    archives: bool = False
    exclude: tuple[str, ...] = ()


def _error(path: str, exc: Exception) -> Report:
    return Report(path, "unknown", "", 0, "error", [], [], error=str(exc))


def scan_data(data: bytes, name: str, options: ScanOptions) -> list[Report]:
    """Recognize APKs before attempting generic ZIP traversal."""

    def analyze(blob: bytes, label: str) -> Report:
        return analyze_bytes(blob, label, policy=options.policy, cache_dir=options.cache_dir)

    try:
        return [analyze(data, name)]
    except UnsupportedFormatError:
        if not options.archives or not archives.is_archive(data, name):
            return []
    reports = []
    for member, content in archives.members(data):
        if excluded(member, options.exclude):
            continue
        label = f"{name}!/{member}"
        try:
            reports.append(analyze(content, label))
        except UnsupportedFormatError:
            continue
        except (OSError, ValueError) as exc:
            reports.append(_error(label, exc))
    return reports


def _scan_path(path: Path, options: ScanOptions) -> list[Report | None]:
    """Return at least one item; None marks an input with nothing to analyze."""
    try:
        if options.archives:
            return scan_data(read_file(path), str(path), options) or [None]
        return [analyze_file(path, policy=options.policy, cache_dir=options.cache_dir)]
    except UnsupportedFormatError:
        return [None]
    except (OSError, ValueError) as exc:
        return [_error(str(path), exc)]


def scan_paths(files: list[Path], options: ScanOptions, jobs: int) -> Iterator[list[Report | None]]:
    """Yield one group per input, in order, with at most one pending result per worker.

    Pass every item of a group to :meth:`BatchScan.record`, including None.
    """
    if jobs <= 1 or len(files) <= 1:
        for path in files:
            yield _scan_path(path, options)
        return
    with ProcessPoolExecutor(max_workers=min(jobs, len(files))) as pool:
        pending = deque()
        for path in files:
            pending.append(pool.submit(_scan_path, path, options))
            if len(pending) == jobs:
                yield pending.popleft().result()
        while pending:
            yield pending.popleft().result()


@dataclass
class BatchScan:
    """Count every input before filtering, without retaining individual reports."""

    only_flagged: bool = False
    baseline: Baseline | None = None
    counts: Counter[str] = field(default_factory=Counter, init=False)
    packers: Counter[str] = field(default_factory=Counter, init=False)
    max_score: int = field(default=0, init=False)  # allowed files do not count
    max_new_score: int = field(default=-1, init=False)  # new or worse than the baseline
    allowed: int = field(default=0, init=False)
    shown: int = field(default=0, init=False)

    @property
    def total(self) -> int:
        return self.counts.total()

    def scan(self, path: Path) -> Report | None:
        [report] = _scan_path(path, ScanOptions())
        return self.record(report)

    def record(self, report: Report | None) -> Report | None:
        if report is None:
            self.counts["unsupported"] += 1
            return None
        worse = self.baseline is not None and self.baseline.compare(report)
        self.counts[report.verdict] += 1
        self.packers.update(report.packers)
        if report.allowed:
            self.allowed += 1
        else:
            self.max_score = max(self.max_score, report.score)
            if worse:
                self.max_new_score = max(self.max_new_score, report.score)
        if self.only_flagged and (report.verdict == "clean" or report.allowed):
            return None
        self.shown += 1
        return report
