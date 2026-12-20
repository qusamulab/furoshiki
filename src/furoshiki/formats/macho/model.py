"""One Mach-O architecture in a thin or universal binary."""

from dataclasses import dataclass

from ...report import Region


@dataclass
class Slice:
    architecture: str
    bits: int
    regions: list[Region]
    encrypted: bool
    code_signature: bool
