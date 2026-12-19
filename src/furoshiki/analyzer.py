from __future__ import annotations

from pathlib import Path

from . import apk, elf, pe
from .apk_rules import APK_RULES
from .elf_rules import ELF_RULES
from .errors import UnsupportedFormatError
from .model import Finding, PEInfo, Report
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


def _score(findings: list[Finding]) -> tuple[list[Finding], int, list[str]]:
    findings = sorted(findings, key=lambda f: -f.score)
    score = min(100, sum(f.score for f in findings))
    packers = sorted({f.packer for f in findings if f.packer})
    return findings, score, packers


def evaluate(info: PEInfo, path: str = "<memory>") -> Report:
    findings, score, packers = _score([f for rule in RULES for f in rule(info)])
    return Report(path=path, sha256=info.sha256, score=score,
                  verdict=verdict_for(score), packers=packers,
                  findings=findings, sections=info.sections,
                  imphash=info.imphash, is_dotnet=info.is_dotnet,
                  rich_valid=info.rich.valid if info.rich else None)


def evaluate_elf(info: elf.ElfInfo, path: str = "<memory>") -> Report:
    findings, score, packers = _score([f for rule in ELF_RULES for f in rule(info)])
    return Report(path=path, sha256=info.sha256, score=score,
                  verdict=verdict_for(score), packers=packers, findings=findings,
                  sections=[s.to_section(i) for i, s in enumerate(info.loads)],
                  format="elf",
                  details={"machine": info.machine, "bits": 64 if info.is_64bit else 32,
                           "interp": info.interp, "section_headers": info.shnum})


def evaluate_apk(info: apk.ApkInfo, path: str = "<memory>") -> Report:
    findings, score, packers = _score([f for rule in APK_RULES for f in rule(info)])
    dex_files = {n: d.class_defs if d.valid else "invalid" for n, d in sorted(info.dex.items())}
    return Report(path=path, sha256=info.sha256, score=score,
                  verdict=verdict_for(score), packers=packers, findings=findings,
                  format="apk",
                  details={"entries": len(info.entries), "dex_classes": dex_files,
                           "native_libs": len(info.native_libs),
                           "assets": len(info.assets)})


def analyze_bytes(data: bytes, path: str = "<memory>") -> Report:
    if data[:2] == b"MZ":
        return evaluate(pe.parse(data), path)
    if data[:4] == elf.ELF_MAGIC:
        return evaluate_elf(elf.parse(data), path)
    if data[:4] == apk.ZIP_MAGIC and apk.is_apk(data):
        return evaluate_apk(apk.parse(data), path)
    raise UnsupportedFormatError("unsupported file format")


def analyze_file(path: str | Path) -> Report:
    p = Path(path)
    if p.stat().st_size > MAX_FILE_SIZE:
        raise ValueError(f"file larger than {MAX_FILE_SIZE} bytes")
    return analyze_bytes(p.read_bytes(), str(p))
