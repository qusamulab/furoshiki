"""Mach-O headers and segment commands, including universal containers."""

from __future__ import annotations

import struct

from ...entropy import shannon
from ...errors import UnsupportedFormatError
from ...report import Region, perms
from .model import Slice

THIN = {0xFEEDFACE: (">", 32), 0xFEEDFACF: (">", 64), 0xCEFAEDFE: ("<", 32), 0xCFFAEDFE: ("<", 64)}
FAT = {0xCAFEBABE: (">", 32), 0xCAFEBABF: (">", 64), 0xBEBAFECA: ("<", 32), 0xBFBAFECA: ("<", 64)}
CPUS = {7: "x86", 0x1000007: "x86_64", 12: "arm", 0x100000C: "arm64", 18: "ppc", 0x1000012: "ppc64"}

# Load commands
LC_SEGMENT, LC_SEGMENT_64 = 0x1, 0x19
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x21, 0x2C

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
) -> Region:
    """Decode one LC_SEGMENT(_64) command holding at most ``budget`` bytes of file data."""
    header, section_size, layout = (72, 80, "4Q4I") if wide else (56, 68, "8I")
    require(length >= header)
    name = bytes(data[pos + 8 : pos + 24]).split(b"\0")[0].decode("ascii", "replace")
    addr, virt, offset, raw, _, prot, sections, _ = struct.unpack_from(
        endian + layout, data, pos + 24
    )
    require(header + sections * section_size <= length)
    require(offset + raw <= len(data) and raw <= budget)
    flags = perms(bool(prot & 1), bool(prot & 2), bool(prot & 4))
    return Region(name, addr, virt, raw, flags, shannon(data[offset : offset + raw]))


def _slice(data: memoryview, expected_cpu: int | None = None) -> Slice:
    require(magic(data) in THIN)
    endian, bits = THIN[magic(data)]
    pos = 32 if bits == 64 else 28
    require(len(data) >= pos)
    cpu, subtype, _, count, commands_size = struct.unpack_from(endian + "5I", data, 4)
    require(expected_cpu is None or expected_cpu == cpu)
    end = pos + commands_size
    require(end <= len(data) and count <= min(MAX_COMMANDS, commands_size // 8))
    regions: list[Region] = []
    encrypted = signed = False
    remaining = len(data)
    for _ in range(count):
        require(pos + 8 <= end)
        cmd, length = struct.unpack_from(endian + "II", data, pos)
        require(8 <= length <= end - pos)
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            require(len(regions) < MAX_SEGMENTS)
            region = _segment(data, pos, length, endian, cmd == LC_SEGMENT_64, remaining)
            remaining -= region.raw_size  # Bound entropy work even for overlapping segments.
            regions.append(region)
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            require(length >= (24 if cmd == LC_ENCRYPTION_INFO_64 else 20))
            offset, size, cryptid = struct.unpack_from(endian + "III", data, pos + 8)
            require(offset + size <= len(data))
            encrypted |= bool(cryptid and size)
        elif cmd == LC_CODE_SIGNATURE:
            require(length >= 16)
            offset, size = struct.unpack_from(endian + "II", data, pos + 8)
            require(offset + size <= len(data))
            signed |= bool(size)
        pos += length
    require(pos == end)
    return Slice(architecture(cpu, subtype), bits, regions, encrypted, signed)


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
