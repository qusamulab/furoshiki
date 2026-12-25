"""macOS Mach-O support."""

import hashlib
from dataclasses import replace

from .. import bundlers
from ..base import FormatResult
from .parser import FAT, THIN, magic, parse
from .rules import evaluate


class _MachO:
    name = "macho"

    def matches(self, data: bytes) -> bool:
        return magic(data) in THIN or magic(data) in FAT

    def analyze(self, data: bytes) -> FormatResult:
        slices = parse(data)
        universal = magic(data) in FAT
        regions = [
            replace(g, name=f"{s.architecture}:{g.name}") if universal else g
            for s in slices
            for g in s.regions
        ]
        return FormatResult(
            hashlib.sha256(data).hexdigest(),
            evaluate(slices),
            regions,
            {
                "universal": universal,
                "architectures": [s.architecture for s in slices],
                "bits": [s.bits for s in slices],
                "code_signature_commands": [s.architecture for s in slices if s.code_signature],
                **bundlers.details(bundlers.identify(data)),
            },
        )


MACHO = _MachO()
