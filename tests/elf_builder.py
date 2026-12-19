"""Build minimal, inert ELF images for tests (no real code)."""

from __future__ import annotations

import struct
from dataclasses import dataclass

PF_X, PF_W, PF_R = 1, 2, 4
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3


@dataclass
class Seg:
    data: bytes
    flags: int
    p_type: int = PT_LOAD
    memsz: int | None = None


def build_elf(segs: list[Seg], entry_seg: int = 0, entry_offset: int = 0,
              is64: bool = True, little: bool = True, e_type: int = 2,
              shnum: int = 1, shoff: int | None = None) -> bytes:
    end = "<" if little else ">"
    ehsize, phentsize = (64, 56) if is64 else (52, 32)
    phoff = ehsize
    off = phoff + phentsize * len(segs)
    base = 0x400000
    phdrs, bodies, vaddrs = b"", b"", []
    for s in segs:
        va = base + off
        vaddrs.append(va)
        memsz = s.memsz if s.memsz is not None else len(s.data)
        if is64:
            phdrs += struct.pack(end + "IIQQQQQQ", s.p_type, s.flags, off, va, va,
                                 len(s.data), memsz, 0x1000)
        else:
            phdrs += struct.pack(end + "IIIIIIII", s.p_type, off, va, va,
                                 len(s.data), memsz, s.flags, 0x1000)
        bodies += s.data
        off += len(s.data)
    total = off
    if shoff is None:
        shoff = total if shnum else 0
    shentsize = 64 if is64 else 40
    entry = vaddrs[entry_seg] + entry_offset if segs else 0

    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1 if little else 2, 1]) + b"\x00" * 9
    fmt = end + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH")
    hdr = ident + struct.pack(fmt, e_type, 62 if is64 else 3, 1, entry, phoff, shoff, 0,
                              ehsize, phentsize, len(segs), shentsize, shnum, 0)
    sh = b"\x00" * (shentsize * shnum) if shoff == total else b""
    return hdr + phdrs + bodies + sh
