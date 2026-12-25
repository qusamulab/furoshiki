"""iOS application package data model shared by the parser and detection rules."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..macho import Slice


@dataclass
class Binary:
    path: str
    slices: list[Slice] | None  # None if the file is not a valid Mach-O


@dataclass
class Resource:
    path: str
    size: int
    entropy: float  # over the first SAMPLE_READ bytes


@dataclass
class IpaInfo:
    sha256: str
    app: str  # "Payload/Name.app/"
    executable: str | None  # CFBundleExecutable, or the bundle name without a readable plist
    main: Binary | None = None  # None if the package does not contain the executable
    embedded: list[Binary] = field(default_factory=list)  # frameworks, libraries, extensions
    resources: list[Resource] = field(default_factory=list)
    fairplay: bool = False  # App Store encryption metadata is present
    entries: int = 0
    skipped: list[str] = field(default_factory=list)  # beyond the size limits
    bundle_id: str | None = None
