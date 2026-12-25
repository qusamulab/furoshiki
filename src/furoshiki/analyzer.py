"""Detect a format and build a scored report using the selected policy."""

from __future__ import annotations

import hashlib
from pathlib import Path

from . import cache
from .config import DEFAULT_POLICY, Policy
from .entropy import profile
from .errors import UnsupportedFormatError
from .formats import FormatResult, detect
from .report import Report, packer_names, score, verdict_for

MAX_FILE_SIZE = 256 * 1024 * 1024


def build_report(
    result: FormatResult, fmt: str, path: str = "<memory>", policy: Policy = DEFAULT_POLICY
) -> Report:
    findings = sorted(result.findings, key=lambda f: -f.score)
    total = score(findings)
    return Report(
        path=path,
        format=fmt,
        sha256=result.sha256,
        score=total,
        verdict=verdict_for(total, policy.suspicious, policy.packed),
        packers=packer_names(findings),
        findings=findings,
        regions=result.regions,
        details=result.details,
    )


def analyze_bytes(
    data: bytes,
    path: str = "<memory>",
    *,
    policy: Policy = DEFAULT_POLICY,
    cache_dir: Path | None = None,
) -> Report:
    if cache_dir:
        file = cache.location(cache_dir, hashlib.sha256(data).hexdigest(), policy)
        cached = cache.load(file, path)
        if cached:
            return cached
    fmt = detect(data)
    if fmt is None:
        raise UnsupportedFormatError("unsupported file format")
    result = fmt.analyze(data)
    for rule in policy.rules:
        hit = rule.match(data, fmt.name)
        if hit:
            result.findings.append(hit)
    result.findings = [f for f in result.findings if f.rule_id not in policy.disable]
    if policy.entropy_map:
        result.details["entropy_map"] = profile(data)
    reason = policy.allowed_reason(result.sha256)
    if reason:
        result.details["allowed"] = reason
    report = build_report(result, fmt.name, path, policy)
    if cache_dir:
        cache.save(file, report)
    return report


def read_file(path: Path) -> bytes:
    size = path.stat().st_size
    if size > MAX_FILE_SIZE:
        raise ValueError(f"file larger than {MAX_FILE_SIZE} bytes")
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    if len(data) != size:
        raise ValueError("file size changed while reading")
    return data


def analyze_file(
    path: str | Path, *, policy: Policy = DEFAULT_POLICY, cache_dir: Path | None = None
) -> Report:
    p = Path(path)
    return analyze_bytes(read_file(p), str(p), policy=policy, cache_dir=cache_dir)
