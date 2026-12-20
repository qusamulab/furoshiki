"""Minimal ELF parser (32/64-bit, little/big endian). Read-only, no dependencies.

Only the parts that matter for packer detection are parsed: the ELF header,
program headers and PT_INTERP. Section headers are counted, not decoded,
because packers routinely strip or corrupt them.
"""

from __future__ import annotations

import hashlib
import struct

from ...entropy import shannon
from ...errors import UnsupportedFormatError
from .model import (
    ET_DYN,
    ET_EXEC,
    PF_R,
    PF_W,
    PF_X,
    PT_DYNAMIC,
    PT_INTERP,
    PT_LOAD,
    ElfInfo,
    Segment,
)

# Keep the model constants available to existing parser callers.
__all__ = [
    "ELF_MAGIC", "HEADER_READ", "MACHINES", "NotELFError", "parse", "ElfInfo", "Segment",
    "PT_LOAD", "PT_DYNAMIC", "PT_INTERP", "PF_X", "PF_W", "PF_R", "ET_EXEC", "ET_DYN",
]

ELF_MAGIC = b"\x7fELF"
HEADER_READ = 0x400

MACHINES = {3: "x86", 40: "arm", 62: "x86_64", 183: "aarch64", 8: "mips", 243: "riscv"}


class NotELFError(UnsupportedFormatError):
    pass


def parse(data: bytes) -> ElfInfo:
    if data[:4] != ELF_MAGIC:
        raise NotELFError("missing ELF magic")
    if len(data) < 0x34:
        raise NotELFError("truncated ELF header")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise NotELFError("bad EI_CLASS / EI_DATA")
    is64 = ei_class == 2
    end = "<" if ei_data == 1 else ">"

    try:
        if is64:
            (e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize,
             e_phnum, e_shentsize, e_shnum, _) = struct.unpack_from(end + "HHIQQQIHHHHHH", data, 16)
        else:
            (e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize,
             e_phnum, e_shentsize, e_shnum, _) = struct.unpack_from(end + "HHIIIIIHHHHHH", data, 16)
    except struct.error as e:
        raise NotELFError(str(e)) from e

    segments: list[Segment] = []
    interp = None
    min_ph = 56 if is64 else 32
    if e_phentsize >= min_ph:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + min_ph > len(data):
                break
            if is64:
                p_type, p_flags, p_off, p_va, _, p_fs, p_ms, _ = struct.unpack_from(
                    end + "IIQQQQQQ", data, off)
            else:
                p_type, p_off, p_va, _, p_fs, p_ms, p_flags, _ = struct.unpack_from(
                    end + "IIIIIIII", data, off)
            body = data[p_off:p_off + p_fs]
            segments.append(Segment(p_type, p_flags, p_off, p_va, p_fs, p_ms, shannon(body)))
            if p_type == PT_INTERP:
                interp = body.split(b"\x00", 1)[0].decode("latin-1", "replace")

    ep_bytes = b""
    for s in segments:
        if s.p_type == PT_LOAD and s.vaddr <= e_entry < s.vaddr + s.filesz:
            off = s.offset + (e_entry - s.vaddr)
            ep_bytes = data[off:off + 64]
            break

    return ElfInfo(
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        is_64bit=is64,
        little_endian=ei_data == 1,
        machine=MACHINES.get(e_machine, f"machine#{e_machine}"),
        elf_type=e_type,
        entry_point=e_entry,
        segments=segments,
        shnum=e_shnum,
        shoff=e_shoff,
        shentsize=e_shentsize,
        interp=interp,
        header_bytes=data[:HEADER_READ],
        tail_bytes=data[-0x40:],
        ep_bytes=ep_bytes,
        file_entropy=shannon(data),
        data=data,
    )
