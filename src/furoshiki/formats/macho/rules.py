"""Heuristic rules for Mach-O files (rule IDs FR3xx).

Each rule counts once across all architectures of a universal binary.
"""

from __future__ import annotations

from collections.abc import Callable

from ...catalog import finding
from ...report import Finding
from ..base import HIGH_ENTROPY, MIN_REGION_SIZE
from .model import MH_BUNDLE, MH_DYLIB, MH_EXECUTE, Segment, Slice

MachORule = Callable[[list[Slice]], list[Finding]]

UPX_MARKER = b"UPX!"

# "" is the single segment of an object file; __IMPORT holds jump stubs in old i386 programs.
STANDARD_CODE_SEGMENTS = {"", "__TEXT", "__TEXT_EXEC", "__IMPORT"}


def _segments(slices: list[Slice], wanted: Callable[[Segment], bool]) -> list[tuple[str, Segment]]:
    return [
        (f"{s.architecture}:{g.name or '<noname>'}", g)
        for s in slices
        for g in s.segments
        if wanted(g)
    ]


def _names(hits: list[tuple[str, Segment]]) -> str:
    return ", ".join(name for name, _ in hits)


def _executables(slices: list[Slice]) -> list[Slice]:
    return [s for s in slices if s.file_type == MH_EXECUTE]


def encrypted_image(slices: list[Slice]) -> list[Finding]:
    encrypted = [s.architecture for s in slices if s.encrypted]
    if not encrypted:
        return []
    return [finding("FR301", "Encrypted Mach-O image", ", ".join(encrypted))]


def upx_marker(slices: list[Slice]) -> list[Finding]:
    where = [
        f"{s.architecture} {place}"
        for s in slices
        for place, data in (("header", s.head), ("trailer", s.tail))
        if UPX_MARKER in data
    ]
    if not where:
        return []
    return [finding("FR302", "UPX marker", f"found in {', '.join(where)}", packer="UPX")]


def high_entropy_segments(slices: list[Slice]) -> list[Finding]:
    hot = _segments(
        slices,
        lambda g: g.executable and g.raw_size >= MIN_REGION_SIZE and g.entropy >= HIGH_ENTROPY,
    )
    return [finding("FR310", "High-entropy executable segment", _names(hot))] if hot else []


def rwx_segments(slices: list[Slice]) -> list[Finding]:
    hits = _segments(slices, lambda g: g.writable and g.executable)
    return [finding("FR320", "Writable + executable segment", _names(hits))] if hits else []


def virtual_only_segments(slices: list[Slice]) -> list[Finding]:
    """Executable memory that is empty on disk: room for unpacked code."""
    # Debug symbol files and linker stubs keep the segment table without its data.
    loadable = [s for s in slices if s.file_type in (MH_EXECUTE, MH_DYLIB, MH_BUNDLE)]
    hits = _segments(
        loadable, lambda g: g.executable and g.raw_size == 0 and g.virtual_size >= 0x1000
    )
    if not hits:
        return []
    detail = ", ".join(f"{name} (vsize 0x{g.virtual_size:x})" for name, g in hits)
    return [finding("FR321", "Executable segment with no file data", detail)]


def entry_point_anomalies(slices: list[Slice]) -> list[Finding]:
    outside, writable = [], []
    for s in _executables(slices):
        if s.entry_point is None:
            continue
        where = f"{s.architecture} entry 0x{s.entry_point:x}"
        segment = s.entry_segment()
        if segment is None or not segment.executable:
            outside.append(where)
        if segment is not None and segment.writable:
            writable.append(f"{where} in {segment.name}")
    out = []
    if outside:
        out.append(finding("FR330", "Entry point outside executable segments", ", ".join(outside)))
    if writable:
        out.append(finding("FR331", "Entry point in writable segment", ", ".join(writable)))
    return out


def no_dynamic_linking(slices: list[Slice]) -> list[Finding]:
    """macOS programs load libSystem; packer stubs use raw system calls instead."""
    static = [s.architecture for s in _executables(slices) if not s.dynamic]
    if not static:
        return []
    return [finding("FR340", "Executable without dynamic linking info", ", ".join(static))]


def nonstandard_segment_names(slices: list[Slice]) -> list[Finding]:
    """Programs may name data segments freely, but code normally lives in __TEXT."""
    odd = _segments(slices, lambda g: g.executable and g.name not in STANDARD_CODE_SEGMENTS)
    if not odd:
        return []
    return [finding("FR350", "Non-standard executable segment name", _names(odd))]


MACHO_RULES: list[MachORule] = [
    encrypted_image,
    upx_marker,
    high_entropy_segments,
    rwx_segments,
    virtual_only_segments,
    entry_point_anomalies,
    no_dynamic_linking,
    nonstandard_segment_names,
]


def evaluate(slices: list[Slice]) -> list[Finding]:
    return [f for rule in MACHO_RULES for f in rule(slices)]
