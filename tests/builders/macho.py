"""Build minimal, inert thin Mach-O images for tests."""

from __future__ import annotations

import struct


def image(cpu=0x100000C, endian="<", wide=True, hot=False):
    header = 32 if wide else 28
    cmd = 72 if wide else 56
    body = bytes(range(256)) * 4 if hot else bytes(1024)
    magic = 0xFEEDFACF if wide else 0xFEEDFACE
    flags = 7 if hot else 5
    prefix = struct.pack(endian + "7I", magic, cpu, 0, 2, 2, cmd + 24, 0).ljust(header, b"\0")
    start = header + cmd + 24
    segment = struct.pack(
        endian + ("II16s4Q4I" if wide else "II16s8I"),
        25 if wide else 1,
        cmd,
        b"__TEXT",
        4096,
        1024,
        start,
        1024,
        7,
        flags,
        0,
        0,
    )
    crypt = struct.pack(endian + "6I", 44, 24, start, 1024, int(hot), 0)
    return prefix + segment + crypt + body
