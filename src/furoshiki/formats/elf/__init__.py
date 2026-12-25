"""Linux ELF support. Rule IDs FR1xx."""

from __future__ import annotations

from .. import bundlers
from ..base import ENTRY_BYTES, FormatResult
from .model import ElfInfo
from .parser import ELF_MAGIC, NotELFError, parse
from .rules import ELF_RULES


class _ELF:
    name = "elf"

    def matches(self, data: bytes) -> bool:
        return data[:4] == ELF_MAGIC

    def evaluate(self, info: ElfInfo) -> FormatResult:
        return FormatResult(
            sha256=info.sha256,
            findings=[f for rule in ELF_RULES for f in rule(info)],
            regions=[s.to_region(i) for i, s in enumerate(info.loads)],
            details={"machine": info.machine, "bits": 64 if info.is_64bit else 32,
                     "interp": info.interp, "program_headers": len(info.segments),
                     "section_headers": info.shnum,
                     "entry_bytes": info.ep_bytes[:ENTRY_BYTES].hex() or None,
                     **bundlers.details(bundlers.identify_elf(info.data))},
        )

    def analyze(self, data: bytes) -> FormatResult:
        return self.evaluate(parse(data))


ELF = _ELF()

__all__ = ["ELF", "ELF_MAGIC", "ElfInfo", "NotELFError", "parse"]
