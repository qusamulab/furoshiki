"""Rich header parsing and checksum validation.

MSVC's linker writes an XOR-encoded "Rich" header between the DOS stub and
the PE header. Its XOR key is a checksum over the DOS header and the
decoded entries, so a key that does not match the recomputed value means
the header was edited or copied from another binary (a common trick to make
a file look like it was built by a different toolchain).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

DANS = 0x536E6144  # "DanS"


@dataclass
class RichHeader:
    offset: int  # file offset of the (encoded) "DanS" marker
    key: int
    entries: list[tuple[int, int]] = field(default_factory=list)  # (comp_id, count)
    computed: int = 0

    @property
    def valid(self) -> bool:
        return self.key == self.computed


def _rol(v: int, n: int) -> int:
    n &= 31
    v &= 0xFFFFFFFF
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def parse(data: bytes) -> RichHeader | None:
    if len(data) < 0x40:
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    end = min(e_lfanew, len(data))
    rich = data.find(b"Rich", 0x40, end)
    if rich == -1 or rich + 8 > len(data):
        return None
    key = struct.unpack_from("<I", data, rich + 4)[0]

    # Walk backwards decoding dwords until the DanS marker.
    pos = rich - 4
    dwords: list[int] = []
    while pos >= 0x40:
        v = struct.unpack_from("<I", data, pos)[0] ^ key
        if v == DANS:
            break
        dwords.append(v)
        pos -= 4
    else:
        return None
    dwords.reverse()
    # dwords = [pad, pad, pad, compid, count, compid, count, ...]
    body = dwords[3:]
    if len(body) % 2:
        return None
    entries = [(body[i], body[i + 1]) for i in range(0, len(body), 2)]

    csum = pos
    for i in range(pos):
        if 0x3C <= i < 0x40:  # e_lfanew is excluded
            continue
        csum = (csum + _rol(data[i], i)) & 0xFFFFFFFF
    for comp_id, count in entries:
        csum = (csum + _rol(comp_id, count)) & 0xFFFFFFFF

    return RichHeader(offset=pos, key=key, entries=entries, computed=csum)
