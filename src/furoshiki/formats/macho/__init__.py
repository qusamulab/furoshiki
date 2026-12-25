"""macOS Mach-O support. Rule IDs FR3xx."""

from __future__ import annotations

import hashlib

from .. import bundlers
from ..base import FormatResult
from .model import Slice
from .parser import FAT, THIN, magic, parse
from .rules import MACHO_RULES


class _MachO:
    name = "macho"

    def matches(self, data: bytes) -> bool:
        return magic(data) in THIN or magic(data) in FAT

    def evaluate(self, slices: list[Slice], data: bytes = b"") -> FormatResult:
        universal = magic(data) in FAT
        return FormatResult(
            hashlib.sha256(data).hexdigest(),
            [f for rule in MACHO_RULES for f in rule(slices)],
            [
                g.to_region(f"{s.architecture}:" if universal else "")
                for s in slices
                for g in s.segments
            ],
            {
                "universal": universal,
                "architectures": [s.architecture for s in slices],
                "bits": [s.bits for s in slices],
                "code_signature_commands": [s.architecture for s in slices if s.code_signature],
                "load_commands": [s.commands for s in slices],
                "load_command_bytes": [s.commands_size for s in slices],
                "entry_bytes": [s.entry_bytes.hex() or None for s in slices],
                **bundlers.details(bundlers.identify(data)),
            },
        )

    def analyze(self, data: bytes) -> FormatResult:
        return self.evaluate(parse(data), data)


MACHO = _MachO()

__all__ = ["MACHO", "Slice", "parse"]
