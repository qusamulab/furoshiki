"""Build minimal, inert thin Mach-O images for tests."""

from __future__ import annotations

import struct

EXECUTE, DYLIB, DSYM = 2, 6, 10
# CPU type -> (thread state flavor, register words, word that holds the program counter)
THREADS = {0x1000007: (4, 42, 32), 0x100000C: (6, 68, 64)}


def image(
    cpu: int = 0x100000C,
    endian: str = "<",
    wide: bool = True,
    hot: bool = False,
    *,
    file_type: int = DYLIB,
    prot: int | None = None,
    name: bytes = b"__TEXT",
    body: bytes | None = None,
    vsize: int | None = None,
    main: int | None = None,
    thread: int | None = None,
    dynamic: bool = False,
) -> bytes:
    """One segment that maps the whole file at 0x1000 when an entry point is given.

    ``main`` is an LC_MAIN file offset, ``thread`` an LC_UNIXTHREAD address (64-bit only).
    """
    if body is None:
        body = bytes(range(256)) * 4 if hot else bytes(1024)
    extra = b""
    count = 2
    if dynamic:
        extra += struct.pack(endian + "3I", 0xE, 32, 12) + b"/usr/lib/dyld".ljust(20, b"\0")
        count += 1
    if main is not None:
        extra += struct.pack(endian + "2I2Q", 0x80000028, 24, main, 0)
        count += 1
    if thread is not None:
        flavor, words, pc = THREADS[cpu]
        state = bytearray(words * 4)
        struct.pack_into(endian + "Q", state, pc * 4, thread)
        extra += struct.pack(endian + "4I", 5, 16 + len(state), flavor, words) + state
        count += 1
    header = 32 if wide else 28
    cmd = 72 if wide else 56
    start = header + cmd + 24 + len(extra)
    magic = 0xFEEDFACF if wide else 0xFEEDFACE
    prefix = struct.pack(
        endian + "7I", magic, cpu, 0, file_type, count, cmd + 24 + len(extra), 0
    ).ljust(header, b"\0")
    whole = main is not None or thread is not None
    offset, raw = (0, start + len(body)) if whole else (start, len(body))
    segment = struct.pack(
        endian + ("II16s4Q4I" if wide else "II16s8I"),
        25 if wide else 1,
        cmd,
        name,
        4096,
        raw if vsize is None else vsize,
        offset,
        raw,
        7,
        (7 if hot else 5) if prot is None else prot,
        0,
        0,
    )
    crypt = struct.pack(endian + "6I", 44, 24, start, len(body), int(hot), 0)
    return prefix + segment + crypt + extra + body
