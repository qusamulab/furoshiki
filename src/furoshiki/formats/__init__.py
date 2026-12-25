from __future__ import annotations

from .apk import APK
from .base import Format, FormatResult
from .elf import ELF
from .ipa import IPA
from .macho import MACHO
from .pe import PE

# Checked in order; the first format that matches wins.
FORMATS: list[Format] = [PE, ELF, APK, MACHO, IPA]
FORMAT_NAMES = tuple(fmt.name for fmt in FORMATS)
SUPPORTED = "PE, ELF, Mach-O, APK or IPA"  # for messages


def detect(data: bytes) -> Format | None:
    for fmt in FORMATS:
        if fmt.matches(data):
            return fmt
    return None


__all__ = ["FORMATS", "FORMAT_NAMES", "SUPPORTED", "Format", "FormatResult", "detect"]
