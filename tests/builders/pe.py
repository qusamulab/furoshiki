"""Build minimal, inert PE32 images for tests.

The generated files contain no real code. Section bodies are zeros or
random bytes, so they are harmless and only exercise the static parser.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

R, W, X, CODE = 0x40000000, 0x80000000, 0x20000000, 0x20
FILE_ALIGN, SECT_ALIGN = 0x200, 0x1000


@dataclass
class Sec:
    name: str
    data: bytes
    flags: int
    vsize: int | None = None  # defaults to len(data) (min 1)


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def build_pe(sections: list[Sec], ep_section: int = 0, ep_offset: int = 0,
             overlay: bytes = b"", header_extra: bytes = b"") -> bytes:
    nsec = len(sections)
    e_lfanew = 0x80
    opt_size = 224
    hdr_len = e_lfanew + 4 + 20 + opt_size + 40 * nsec + len(header_extra)
    size_of_headers = _align(hdr_len, FILE_ALIGN)

    # layout
    raw_ptr = size_of_headers
    va = SECT_ALIGN
    table, bodies = b"", b""
    vas = []
    for s in sections:
        raw_size = _align(len(s.data), FILE_ALIGN) if s.data else 0
        vsize = s.vsize if s.vsize is not None else max(len(s.data), 1)
        vas.append(va)
        table += struct.pack("<8sIIIIIIHHI", s.name.encode("latin-1")[:8], vsize, va,
                             raw_size, raw_ptr if raw_size else 0, 0, 0, 0, 0, s.flags)
        bodies += s.data.ljust(raw_size, b"\x00")
        raw_ptr += raw_size
        va += _align(vsize, SECT_ALIGN)
    size_of_image = va
    ep = vas[ep_section] + ep_offset if sections else 0

    dos = b"MZ" + b"\x00" * 0x3A + struct.pack("<I", e_lfanew)
    dos = dos.ljust(e_lfanew, b"\x00")
    file_hdr = struct.pack("<HHIIIHH", 0x14C, nsec, 0, 0, 0, opt_size, 0x0102)
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 14, 0, 0, 0, 0, ep, 0x1000, 0, 0x400000, SECT_ALIGN, FILE_ALIGN,
        6, 0, 0, 0, 6, 0, 0, size_of_image, size_of_headers, 0, 3, 0x8140,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + b"\x00" * (16 * 8)
    assert len(opt) == opt_size
    headers = (dos + b"PE\x00\x00" + file_hdr + opt + table + header_extra)
    return headers.ljust(size_of_headers, b"\x00") + bodies + overlay
