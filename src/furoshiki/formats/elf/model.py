"""ELF data model shared by the parser and detection rules."""

from __future__ import annotations

from dataclasses import dataclass, field

from ...report import Region, perms

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PF_X, PF_W, PF_R = 1, 2, 4
ET_EXEC, ET_DYN = 2, 3


@dataclass
class Segment:
    p_type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    entropy: float

    @property
    def executable(self) -> bool:
        return bool(self.flags & PF_X)

    @property
    def writable(self) -> bool:
        return bool(self.flags & PF_W)

    def contains(self, addr: int) -> bool:
        return self.vaddr <= addr < self.vaddr + max(self.memsz, self.filesz)

    def to_region(self, index: int) -> Region:
        return Region(f"LOAD{index}", self.vaddr, self.memsz, self.filesz,
                      perms(bool(self.flags & PF_R), self.writable, self.executable),
                      self.entropy)


@dataclass
class ElfInfo:
    sha256: str
    size: int
    is_64bit: bool
    little_endian: bool
    machine: str
    elf_type: int
    entry_point: int
    segments: list[Segment]
    shnum: int
    shoff: int
    shentsize: int
    interp: str | None = None
    header_bytes: bytes = b""
    tail_bytes: bytes = b""
    ep_bytes: bytes = b""  # bytes at the entry point (file offset)
    file_entropy: float = 0.0
    data: bytes = field(default=b"", repr=False)

    @property
    def loads(self) -> list[Segment]:
        return [s for s in self.segments if s.p_type == PT_LOAD]

    def has(self, p_type: int) -> bool:
        return any(s.p_type == p_type for s in self.segments)

    def ep_segment(self) -> Segment | None:
        for s in self.loads:
            if s.contains(self.entry_point):
                return s
        return None
