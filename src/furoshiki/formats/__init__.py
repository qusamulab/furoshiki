from __future__ import annotations

from .apk import APK
from .base import Format, FormatResult
from .elf import ELF
from .pe import PE

# Checked in order; the first format that matches wins.
FORMATS: list[Format] = [PE, ELF, APK]


def detect(data: bytes) -> Format | None:
    for fmt in FORMATS:
        if fmt.matches(data):
            return fmt
    return None


__all__ = ["FORMATS", "Format", "FormatResult", "detect"]
