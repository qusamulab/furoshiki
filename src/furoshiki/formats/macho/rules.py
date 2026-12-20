"""Count each indicator once across all architectures."""

from ...catalog import finding
from ...report import Finding
from ..base import HIGH_ENTROPY, MIN_REGION_SIZE
from .model import Slice


def evaluate(slices: list[Slice]) -> list[Finding]:
    findings = []
    encrypted = [s.architecture for s in slices if s.encrypted]
    if encrypted:
        findings.append(finding("FR301", "Encrypted Mach-O image", ", ".join(encrypted)))
    segments = [(f"{s.architecture}:{g.name}", g) for s in slices for g in s.regions]
    hot = [
        name
        for name, g in segments
        if "X" in g.perms and g.raw_size >= MIN_REGION_SIZE and g.entropy >= HIGH_ENTROPY
    ]
    if hot:
        findings.append(finding("FR310", "High-entropy executable segment", ", ".join(hot)))
    wx = [name for name, g in segments if g.perms.endswith("WX")]
    if wx:
        findings.append(finding("FR320", "Writable + executable segment", ", ".join(wx)))
    return findings
