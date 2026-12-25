"""Heuristic rules for iOS packages (rule IDs FR4xx).

The Mach-O rules (FR3xx) also run on the main executable and count in full,
because that file is the program. Embedded binaries only add FR410.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import PurePosixPath

from ...catalog import finding
from ...report import PACKED, Finding, packer_names, score
from ..apk.signatures import COMPRESSED_EXTS
from ..base import OPAQUE_ENTROPY
from ..macho import evaluate as evaluate_macho
from .model import Binary, IpaInfo

IpaRule = Callable[[IpaInfo], list[Finding]]

# Asset catalogs, compiled models and similar files that iOS stores compressed
IOS_COMPRESSED_EXTS = COMPRESSED_EXTS | {
    ".car", ".caf", ".heic", ".heif", ".mov", ".m4v", ".lottie", ".usdz", ".reality",
    ".mlmodelc", ".espresso", ".astc", ".ktx", ".pvr", ".realm", ".lzfse",
}  # fmt: skip


def _code_findings(info: IpaInfo, binary: Binary | None) -> list[Finding]:
    """Expect encrypted, high-entropy code when App Store metadata is present."""
    if binary is None or not binary.slices:
        return []
    findings = evaluate_macho(binary.slices)
    if info.fairplay and any(s.encrypted for s in binary.slices):
        findings = [f for f in findings if f.rule_id not in ("FR301", "FR310")]
    return findings


def main_executable(info: IpaInfo) -> list[Finding]:
    if info.main and info.main.slices:
        return _code_findings(info, info.main)
    if info.executable in info.skipped:
        return []  # too large to read, which says nothing about its content
    detail = "not a valid Mach-O file" if info.main else "missing from the package"
    return [finding("FR401", "No valid main executable", f"{info.executable} {detail}")]


def packed_embedded_code(info: IpaInfo) -> list[Finding]:
    out = []
    for binary in info.embedded:
        findings = _code_findings(info, binary)
        total = score(findings)
        if total >= PACKED:
            packers = packer_names(findings)
            names = f" [{', '.join(packers)}]" if packers else ""
            out.append(
                finding(
                    "FR410",
                    "Packed embedded binary",
                    f"{binary.path} scored {total} as Mach-O{names}",
                    packer=packers[0] if packers else None,
                )
            )
    return out


def opaque_resources(info: IpaInfo) -> list[Finding]:
    hits = [
        r
        for r in info.resources
        if r.entropy >= OPAQUE_ENTROPY
        and PurePosixPath(r.path).suffix.lower() not in IOS_COMPRESSED_EXTS
    ]
    if not hits:
        return []
    detail = ", ".join(f"{r.path} ({r.size // 1024} KiB, H={r.entropy:.2f})" for r in hits[:4])
    if len(hits) > 4:
        detail += f" ... (+{len(hits) - 4})"
    return [finding("FR420", "Encrypted-looking resources", detail)]


IPA_RULES: list[IpaRule] = [main_executable, packed_embedded_code, opaque_resources]
