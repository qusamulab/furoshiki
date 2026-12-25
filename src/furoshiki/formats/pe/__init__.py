"""Windows PE (EXE / DLL) support. Rule IDs FR0xx."""

from __future__ import annotations

from ...report import Region, perms
from .. import bundlers
from ..base import ENTRY_BYTES, FormatResult
from .model import PEInfo
from .parser import NotPEError, parse
from .rules import RULES


class _PE:
    name = "pe"

    def matches(self, data: bytes) -> bool:
        return data[:2] == b"MZ"

    def evaluate(self, info: PEInfo) -> FormatResult:
        return FormatResult(
            sha256=info.sha256,
            findings=[f for rule in RULES for f in rule(info)],
            regions=[Region(s.name, s.virtual_address, s.virtual_size, s.raw_size,
                            perms(s.readable, s.writable, s.executable), s.entropy)
                     for s in info.sections],
            details={
                "bits": 64 if info.is_64bit else 32,
                "imphash": info.imphash or None,
                "rich_valid": info.rich.valid if info.rich else None,
                "authenticode": info.authenticode,
                "dotnet": info.is_dotnet,
                "entry_bytes": info.ep_bytes[:ENTRY_BYTES].hex() or None,
                **bundlers.details(
                    bundlers.identify_pe(
                        info.data, info.payload_offset, {s.name for s in info.sections}
                    )
                ),
            },
        )

    def analyze(self, data: bytes) -> FormatResult:
        return self.evaluate(parse(data))


PE = _PE()

__all__ = ["PE", "NotPEError", "PEInfo", "parse"]
