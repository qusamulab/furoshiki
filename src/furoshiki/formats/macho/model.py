"""Mach-O data model shared by the parser and detection rules."""

from __future__ import annotations

from dataclasses import dataclass, field

from ...report import Region, perms

MH_EXECUTE, MH_DYLIB, MH_BUNDLE = 2, 6, 8
VM_PROT_READ, VM_PROT_WRITE, VM_PROT_EXECUTE = 1, 2, 4


@dataclass
class Segment:
    name: str
    address: int
    virtual_size: int
    offset: int  # relative to the start of the slice
    raw_size: int
    protection: int  # initial protection
    entropy: float

    @property
    def executable(self) -> bool:
        return bool(self.protection & VM_PROT_EXECUTE)

    @property
    def writable(self) -> bool:
        return bool(self.protection & VM_PROT_WRITE)

    def contains(self, address: int) -> bool:
        return self.address <= address < self.address + self.virtual_size

    def to_region(self, prefix: str = "") -> Region:
        flags = perms(bool(self.protection & VM_PROT_READ), self.writable, self.executable)
        return Region(
            prefix + self.name,
            self.address,
            self.virtual_size,
            self.raw_size,
            flags,
            self.entropy,
        )


@dataclass
class Slice:
    """One architecture in a thin or universal binary."""

    architecture: str
    bits: int
    segments: list[Segment]
    file_type: int = MH_EXECUTE
    commands: int = 0
    commands_size: int = 0
    encrypted: bool = False
    code_signature: bool = False
    dynamic: bool = False  # names a dynamic linker or at least one library
    entry_point: int | None = None  # virtual address
    entry_bytes: bytes = b""
    head: bytes = field(default=b"", repr=False)  # start of the slice, including load commands
    tail: bytes = field(default=b"", repr=False)

    def entry_segment(self) -> Segment | None:
        if self.entry_point is None:
            return None
        return next((s for s in self.segments if s.contains(self.entry_point)), None)
