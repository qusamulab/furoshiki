"""Mach-O headers and segment commands, including universal containers."""

from __future__ import annotations

import struct

from ...entropy import shannon
from ...errors import UnsupportedFormatError
from ..base import ENTRY_BYTES
from .model import Segment, Slice

THIN = {0xFEEDFACE: (">", 32), 0xFEEDFACF: (">", 64), 0xCEFAEDFE: ("<", 32), 0xCFFAEDFE: ("<", 64)}
FAT = {0xCAFEBABE: (">", 32), 0xCAFEBABF: (">", 64), 0xBEBAFECA: ("<", 32), 0xBFBAFECA: ("<", 64)}
CPUS = {7: "x86", 0x1000007: "x86_64", 12: "arm", 0x100000C: "arm64", 18: "ppc", 0x1000012: "ppc64"}

# Load commands
LC_SEGMENT, LC_SEGMENT_64 = 0x1, 0x19
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x21, 0x2C
LC_UNIXTHREAD, LC_MAIN = 0x5, 0x80000028
# LC_LOAD_DYLIB, LC_LOAD_DYLINKER, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB
DYNAMIC_COMMANDS = {0xC, 0xE, 0x80000018, 0x8000001F}

# CPU type -> (thread state flavor, offset of the program counter in it, its size)
THREAD_ENTRY = {
    7: (1, 40, 4),
    0x1000007: (4, 128, 8),
    12: (1, 60, 4),
    0x100000C: (6, 256, 8),
}
HEAD_READ, TAIL_READ = 0x1000, 0x40

MAX_COMMANDS = 16384
MAX_SEGMENTS = 512
MAX_SLICES = 32


def architecture(cpu: int, subtype: int) -> str:
    subtype &= 0x00FFFFFF  # High byte contains feature flags.
    if cpu == 0x100000C:
        return {2: "arm64e", 3: "arm64.x1", 12: "arm64e.x1"}.get(subtype, "arm64")
    if cpu == 0x1000007 and subtype == 8:
        return "x86_64h"
    return CPUS.get(cpu, f"cpu#{cpu}")


def magic(data: bytes | memoryview) -> int:
    return int.from_bytes(data[:4], "big")


def require(ok: bool) -> None:
    if not ok:
        raise UnsupportedFormatError("invalid Mach-O layout")


def _segment(
    data: memoryview, pos: int, length: int, endian: str, wide: bool, budget: int
) -> Segment:
    """Decode one LC_SEGMENT(_64) command holding at most ``budget`` bytes of file data."""
    header, section_size, layout = (72, 80, "4Q4I") if wide else (56, 68, "8I")
    require(length >= header)
    name = bytes(data[pos + 8 : pos + 24]).split(b"\0")[0].decode("ascii", "replace")
    addr, virt, offset, raw, _, prot, sections, _ = struct.unpack_from(
        endian + layout, data, pos + 24
    )
    require(header + sections * section_size <= length)
    require(offset + raw <= len(data) and raw <= budget)
    return Segment(name, addr, virt, offset, raw, prot, shannon(data[offset : offset + raw]))


def _thread_entry(data: memoryview, pos: int, length: int, endian: str, cpu: int) -> int | None:
    """Program counter from LC_UNIXTHREAD, or None for an unknown thread state."""
    if cpu not in THREAD_ENTRY or length < 16:
        return None
    flavor, offset, size = THREAD_ENTRY[cpu]
    if struct.unpack_from(endian + "I", data, pos + 8)[0] != flavor or 16 + offset + size > length:
        return None
    return struct.unpack_from(endian + ("Q" if size == 8 else "I"), data, pos + 16 + offset)[0]


def _entry_bytes(data: memoryview, image: Slice) -> bytes:
    segment = image.entry_segment()
    if segment is None:
        return b""
    start = image.entry_point - segment.address
    size = min(ENTRY_BYTES, max(0, segment.raw_size - start))
    return bytes(data[segment.offset + start : segment.offset + start + size])


def _slice(data: memoryview, expected_cpu: int | None = None) -> Slice:
    require(magic(data) in THIN)
    endian, bits = THIN[magic(data)]
    pos = 32 if bits == 64 else 28
    require(len(data) >= pos)
    cpu, subtype, file_type, count, commands_size = struct.unpack_from(endian + "5I", data, 4)
    require(expected_cpu is None or expected_cpu == cpu)
    end = pos + commands_size
    require(end <= len(data) and count <= min(MAX_COMMANDS, commands_size // 8))
    image = Slice(
        architecture(cpu, subtype),
        bits,
        [],
        file_type=file_type,
        commands=count,
        commands_size=commands_size,
        head=bytes(data[:HEAD_READ]),
        tail=bytes(data[-TAIL_READ:]),
    )
    main_offset = None
    remaining = len(data)
    for _ in range(count):
        require(pos + 8 <= end)
        cmd, length = struct.unpack_from(endian + "II", data, pos)
        require(8 <= length <= end - pos)
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            require(len(image.segments) < MAX_SEGMENTS)
            segment = _segment(data, pos, length, endian, cmd == LC_SEGMENT_64, remaining)
            remaining -= segment.raw_size  # Bound entropy work even for overlapping segments.
            image.segments.append(segment)
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            require(length >= (24 if cmd == LC_ENCRYPTION_INFO_64 else 20))
            offset, size, cryptid = struct.unpack_from(endian + "III", data, pos + 8)
            require(offset + size <= len(data))
            image.encrypted |= bool(cryptid and size)
        elif cmd == LC_CODE_SIGNATURE:
            require(length >= 16)
            offset, size = struct.unpack_from(endian + "II", data, pos + 8)
            require(offset + size <= len(data))
            image.code_signature |= bool(size)
        elif cmd == LC_MAIN and length >= 16:
            main_offset = struct.unpack_from(endian + "Q", data, pos + 8)[0]
        elif cmd == LC_UNIXTHREAD:
            image.entry_point = _thread_entry(data, pos, length, endian, cpu)
        elif cmd in DYNAMIC_COMMANDS:
            image.dynamic = True
        pos += length
    require(pos == end)
    if main_offset is not None:
        # LC_MAIN counts from the Mach-O header, which the segment at file offset 0 maps.
        header = next((s for s in image.segments if s.offset == 0 and s.raw_size), None)
        image.entry_point = header.address + main_offset if header else None
    image.entry_bytes = _entry_bytes(data, image)
    return image


def parse(data: bytes) -> list[Slice]:
    view = memoryview(data)
    if magic(data) not in FAT:
        return [_slice(view)]
    endian, bits = FAT[magic(data)]
    require(len(data) >= 8)
    count = struct.unpack_from(endian + "I", data, 4)[0]
    stride = 32 if bits == 64 else 20
    start = 8 + count * stride
    require(1 <= count <= MAX_SLICES and start <= len(data))
    slices = []
    ranges = []
    for i in range(count):
        layout = "IIQQ" if bits == 64 else "IIII"
        cpu, _, offset, size = struct.unpack_from(endian + layout, data, 8 + stride * i)
        require(start <= offset and offset + size <= len(data))
        require(all(offset >= b or offset + size <= a for a, b in ranges))
        ranges.append((offset, offset + size))
        slices.append(_slice(view[offset : offset + size], cpu))
    return slices
