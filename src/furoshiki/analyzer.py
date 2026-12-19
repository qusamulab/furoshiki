from __future__ import annotations

from pathlib import Path

from .model import PEInfo, Report
from .pe import parse
from .rules import RULES

SUSPICIOUS = 30
PACKED = 60
MAX_FILE_SIZE = 256 * 1024 * 1024


def verdict_for(score: int) -> str:
    if score >= PACKED:
        return "packed"
    if score >= SUSPICIOUS:
        return "suspicious"
    return "clean"


def evaluate(info: PEInfo, path: str = "<memory>") -> Report:
    findings = [f for rule in RULES for f in rule(info)]
    findings.sort(key=lambda f: -f.score)
    score = min(100, sum(f.score for f in findings))
    packers = sorted({f.packer for f in findings if f.packer})
    return Report(path=path, sha256=info.sha256, score=score,
                  verdict=verdict_for(score), packers=packers,
                  findings=findings, sections=info.sections,
                  imphash=info.imphash, is_dotnet=info.is_dotnet,
                  rich_valid=info.rich.valid if info.rich else None)


def analyze_bytes(data: bytes, path: str = "<memory>") -> Report:
    return evaluate(parse(data), path)


def analyze_file(path: str | Path) -> Report:
    p = Path(path)
    if p.stat().st_size > MAX_FILE_SIZE:
        raise ValueError(f"file larger than {MAX_FILE_SIZE} bytes")
    return analyze_bytes(p.read_bytes(), str(p))
