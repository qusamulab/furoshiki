"""Name the installer or application bundler that built an executable.

Bundlers append a compressed payload, which looks like packing. The name
explains the score but never changes it: anyone can add these markers to a file.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable

# Bootloaders assemble this value at run time, so it only occurs in real archives.
PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
PYINSTALLER_LAYOUT = struct.Struct(">8s4I64s")  # magic, package, TOC start and size, version, name

NSIS_HEADER = b"\xef\xbe\xad\xdeNullsoftInst"
INNO_HEADER = b"Inno Setup Setup Data ("
NUITKA_VARIABLE = "NUITKA_ONEFILE_PARENT"  # wide on Windows

# Archive signatures directly after the last PE section
SFX_PAYLOADS = {
    b"7z\xbc\xaf\x27\x1c": "7-Zip SFX",
    b";!@Install@!UTF-8!": "7-Zip SFX",
    b"Rar!\x1a\x07": "WinRAR SFX",
}


def _is_pyinstaller(data: bytes) -> bool:
    pos = data.rfind(PYINSTALLER_COOKIE)
    if pos < 0 or pos + PYINSTALLER_LAYOUT.size > len(data):
        return False
    _, package, toc, toc_size, _, library = PYINSTALLER_LAYOUT.unpack_from(data, pos)
    return package <= pos + PYINSTALLER_LAYOUT.size and toc + toc_size <= package and any(library)


def _is_nuitka(data: bytes) -> bool:
    return NUITKA_VARIABLE.encode() in data or NUITKA_VARIABLE.encode("utf-16-le") in data


def identify(data: bytes) -> list[str]:
    """Bundlers that support several executable formats."""
    names = []
    if _is_pyinstaller(data):
        names.append("PyInstaller")
    if _is_nuitka(data):
        names.append("Nuitka")
    return names


def identify_pe(data: bytes, payload: int, sections: Iterable[str]) -> list[str]:
    """``payload`` is the file offset after the last section."""
    names = identify(data)
    if data.find(NSIS_HEADER, payload) >= 0:
        names.append("NSIS")
    if data.find(INNO_HEADER, payload) >= 0:
        names.append("Inno Setup")
    if ".wixburn" in sections:
        names.append("WiX Burn")
    names += {name for magic, name in SFX_PAYLOADS.items() if data.startswith(magic, payload)}
    return names


def identify_elf(data: bytes) -> list[str]:
    names = identify(data)
    if data[8:11] in (b"AI\x01", b"AI\x02"):
        names.append("AppImage")
    return names


def details(names: list[str]) -> dict[str, list[str]]:
    """Omit the key when nothing was found."""
    return {"bundler": names} if names else {}
