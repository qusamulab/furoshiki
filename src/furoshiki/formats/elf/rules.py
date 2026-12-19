"""Heuristic rules for ELF files (rule IDs FR1xx)."""

from __future__ import annotations

from collections.abc import Callable

from ...report import Finding
from ..base import HIGH_ENTROPY, MIN_REGION_SIZE
from .parser import ET_DYN, ET_EXEC, PT_DYNAMIC, PT_INTERP, ElfInfo

ElfRule = Callable[[ElfInfo], list[Finding]]

UPX_MARKERS = (b"UPX!", b"$Info: This file is packed with the UPX")


def upx_marker(info: ElfInfo) -> list[Finding]:
    where = []
    if any(m in info.header_bytes for m in UPX_MARKERS):
        where.append("header")
    if b"UPX!" in info.tail_bytes:
        where.append("trailer")
    if not where and UPX_MARKERS[1] in info.data:
        where.append("body")
    if not where:
        return []
    return [Finding("FR101", "UPX marker", 40, f"found in {', '.join(where)}", packer="UPX")]


def no_section_headers(info: ElfInfo) -> list[Finding]:
    if info.elf_type not in (ET_EXEC, ET_DYN):
        return []
    if info.shnum == 0 or info.shoff == 0:
        return [Finding("FR102", "No section headers", 20,
                        "section header table removed (packers, sstrip)")]
    if info.shoff + info.shnum * info.shentsize > info.size:
        return [Finding("FR103", "Section header table out of bounds", 15,
                        f"shoff 0x{info.shoff:x} + {info.shnum} entries exceeds file size")]
    return []


def high_entropy_segments(info: ElfInfo) -> list[Finding]:
    hot = [(i, s) for i, s in enumerate(info.loads)
           if s.filesz >= MIN_REGION_SIZE and s.entropy >= HIGH_ENTROPY]
    if not hot:
        return []
    detail = ", ".join(f"LOAD{i}={s.entropy:.2f}" for i, s in hot)
    return [Finding("FR110", "High-entropy LOAD segment(s)", 25,
                    f"entropy >= {HIGH_ENTROPY}: {detail}")]


def entry_point_anomalies(info: ElfInfo) -> list[Finding]:
    if not info.loads or info.entry_point == 0:
        return []
    s = info.ep_segment()
    if s is None:
        return [Finding("FR120", "Entry point outside LOAD segments", 25,
                        f"entry 0x{info.entry_point:x}")]
    out = []
    if s.writable:
        out.append(Finding("FR121", "Entry point in writable segment", 20,
                           f"entry 0x{info.entry_point:x}"))
    if not s.executable:
        out.append(Finding("FR122", "Entry point in non-executable segment", 15,
                           f"entry 0x{info.entry_point:x}"))
    return out


def rwx_segments(info: ElfInfo) -> list[Finding]:
    rwx = [f"LOAD{i}" for i, s in enumerate(info.loads) if s.writable and s.executable]
    if not rwx:
        return []
    return [Finding("FR130", "Writable + executable LOAD segment(s)", 15, ", ".join(rwx))]


def memory_expansion(info: ElfInfo) -> list[Finding]:
    filesz = sum(s.filesz for s in info.loads)
    memsz = sum(s.memsz for s in info.loads)
    if filesz == 0 or memsz / filesz < 3:
        return []
    return [Finding("FR131", "Memory image much larger than file", 15,
                    f"memsz/filesz = {memsz / filesz:.1f}x (room for unpacked code)")]


def dyn_without_dynamic(info: ElfInfo) -> list[Finding]:
    """PIE / shared objects always carry PT_DYNAMIC; packers drop it."""
    if info.elf_type != ET_DYN or info.has(PT_DYNAMIC) or info.has(PT_INTERP):
        return []
    return [Finding("FR140", "ET_DYN without PT_DYNAMIC / PT_INTERP", 15,
                    "position-independent image with no dynamic linking info")]


ELF_RULES: list[ElfRule] = [
    upx_marker,
    no_section_headers,
    high_entropy_segments,
    entry_point_anomalies,
    rwx_segments,
    memory_expansion,
    dyn_without_dynamic,
]
