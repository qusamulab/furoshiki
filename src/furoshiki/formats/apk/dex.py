"""Minimal DEX header parser with checksum validation."""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

DEX_MAGIC = b"dex\n"
HEADER_SIZE = 0x70


@dataclass
class DexInfo:
    valid: bool  # has a well-formed DEX header
    version: str = ""
    checksum: int = 0
    computed_checksum: int = 0
    file_size: int = 0
    string_ids: int = 0
    class_defs: int = 0

    @property
    def checksum_ok(self) -> bool:
        return self.valid and self.checksum == self.computed_checksum


def parse(data: bytes) -> DexInfo:
    if len(data) < HEADER_SIZE or data[:4] != DEX_MAGIC or data[7] != 0:
        return DexInfo(valid=False)
    version = data[4:7].decode("latin-1", "replace")
    checksum, = struct.unpack_from("<I", data, 8)
    file_size, = struct.unpack_from("<I", data, 32)
    string_ids, = struct.unpack_from("<I", data, 56)
    class_defs, = struct.unpack_from("<I", data, 96)
    return DexInfo(
        valid=True,
        version=version,
        checksum=checksum,
        computed_checksum=zlib.adler32(data[12:]) & 0xFFFFFFFF,
        file_size=file_size,
        string_ids=string_ids,
        class_defs=class_defs,
    )
