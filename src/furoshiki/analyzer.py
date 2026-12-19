"""Entry points: detect the format, run its rules and build a scored Report."""

from __future__ import annotations

from pathlib import Path

from .errors import UnsupportedFormatError
from .formats import FormatResult, detect
from .report import Finding, Report, verdict_for

MAX_FILE_SIZE = 256 * 1024 * 1024


def score(findings: list[Finding]) -> int:
    return min(100, sum(f.score for f in findings))


def build_report(result: FormatResult, fmt: str, path: str = "<memory>") -> Report:
    findings = sorted(result.findings, key=lambda f: -f.score)
    total = score(findings)
    return Report(path=path, format=fmt, sha256=result.sha256, score=total,
                  verdict=verdict_for(total),
                  packers=sorted({f.packer for f in findings if f.packer}),
                  findings=findings, regions=result.regions, details=result.details)


def analyze_bytes(data: bytes, path: str = "<memory>") -> Report:
    fmt = detect(data)
    if fmt is None:
        raise UnsupportedFormatError("unsupported file format")
    return build_report(fmt.analyze(data), fmt.name, path)


def analyze_file(path: str | Path) -> Report:
    p = Path(path)
    if p.stat().st_size > MAX_FILE_SIZE:
        raise ValueError(f"file larger than {MAX_FILE_SIZE} bytes")
    return analyze_bytes(p.read_bytes(), str(p))
