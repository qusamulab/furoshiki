"""APK data model shared by the parser and detection rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePosixPath

from .dex import DexInfo


@dataclass
class ApkEntry:
    name: str
    size: int
    compressed_size: int
    encrypted_flag: bool
    entropy: float = 0.0  # over the first SAMPLE_READ bytes
    head: bytes = b""  # first 8 bytes, for magic checks

    @property
    def basename(self) -> str:
        return PurePosixPath(self.name).name


@dataclass
class ApkInfo:
    sha256: str
    size: int
    entries: list[ApkEntry]
    dex: dict[str, DexInfo]  # classes*.dex at the root
    dex_data: dict[str, bytes] = field(default_factory=dict, repr=False)
    native_libs: dict[str, bytes] = field(default_factory=dict, repr=False)
    manifest: bytes = field(default=b"", repr=False)
    duplicate_names: list[str] = field(default_factory=list)

    @property
    def assets(self) -> list[ApkEntry]:
        return [e for e in self.entries if e.name.startswith("assets/")]
