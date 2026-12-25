"""Contract between the analyzer and the per-format packages.

Each package under ``formats/`` exposes one object implementing
:class:`Format`. To add a format, add a package and register it in
``formats/__init__.py``; the analyzer and CLI need no changes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from ..report import Finding, Region

# Thresholds shared by all formats
HIGH_ENTROPY = 7.2
OPAQUE_ENTROPY = 7.9  # encrypted payloads sit very close to 8.0
MIN_REGION_SIZE = 512
ENTRY_BYTES = 16  # reported at the entry point, used for YARA rule generation


@dataclass
class FormatResult:
    sha256: str
    findings: list[Finding]
    regions: list[Region] = field(default_factory=list)
    details: dict = field(default_factory=dict)


class Format(Protocol):
    name: str

    def matches(self, data: bytes) -> bool:
        """Cheap check, usually magic bytes."""
        ...

    def analyze(self, data: bytes) -> FormatResult:
        """Parse and run every rule. Raise UnsupportedFormatError if unparsable."""
        ...
