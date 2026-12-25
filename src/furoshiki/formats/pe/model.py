"""PE data model. Rules operate on these objects, never on pefile directly,
so every heuristic can be unit-tested without real binaries."""

from __future__ import annotations

from dataclasses import dataclass, field

from .rich import RichHeader

# IMAGE_SCN_* characteristics
SCN_CNT_CODE = 0x00000020
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    characteristics: int
    entropy: float

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE))

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_WRITE)

    @property
    def readable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_READ)

    def contains_rva(self, rva: int) -> bool:
        size = max(self.virtual_size, self.raw_size)
        return self.virtual_address <= rva < self.virtual_address + size


@dataclass
class PEInfo:
    sha256: str
    size: int
    is_64bit: bool
    entry_point: int  # RVA
    sections: list[Section]
    imports: dict[str, list[str]]  # dll (lower-case) -> function names
    ep_bytes: bytes = b""  # first bytes at the entry point
    header_bytes: bytes = b""  # first 0x400 bytes of the file
    overlay_size: int = 0
    overlay_entropy: float = 0.0
    tls_callbacks: int = 0
    imphash: str = ""
    rich: RichHeader | None = None
    is_dotnet: bool = False
    data: bytes = field(default=b"", repr=False)  # whole file, for string scans
    payload_offset: int = 0  # end of the last section; a signature does not move it
    authenticode: dict = field(default_factory=dict)

    def ep_section(self) -> Section | None:
        for s in self.sections:
            if s.contains_rva(self.entry_point):
                return s
        return None

    @property
    def import_count(self) -> int:
        return sum(len(v) for v in self.imports.values())
