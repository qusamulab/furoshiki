"""Extract a PEInfo from raw bytes using pefile. Read-only; nothing is executed."""

from __future__ import annotations

import hashlib

import pefile

from ...entropy import shannon
from ...errors import UnsupportedFormatError
from . import authenticode, rich
from .model import PEInfo, Section

EP_READ = 64
HEADER_READ = 0x400


class NotPEError(UnsupportedFormatError):
    pass


def _section_name(raw: bytes) -> str:
    return raw.rstrip(b"\x00").decode("latin-1")


def parse(data: bytes) -> PEInfo:
    if data[:2] != b"MZ":
        raise NotPEError("missing MZ header")
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as e:
        raise NotPEError(str(e)) from e

    try:
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            ]
        )
    except Exception:  # malformed directories are common in packed files
        pass

    sections = [
        Section(
            name=_section_name(s.Name),
            virtual_address=s.VirtualAddress,
            virtual_size=s.Misc_VirtualSize,
            raw_size=s.SizeOfRawData,
            characteristics=s.Characteristics,
            entropy=shannon(s.get_data()),
        )
        for s in pe.sections
    ]

    imports: dict[str, list[str]] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("latin-1", "replace").lower()
        names = imports.setdefault(dll, [])
        for imp in entry.imports:
            if imp.name:
                names.append(imp.name.decode("latin-1", "replace"))
            else:
                names.append(f"ord#{imp.ordinal}")

    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    try:
        ep_bytes = pe.get_data(ep, EP_READ)
    except Exception:
        ep_bytes = b""

    overlay_off = pe.get_overlay_data_start_offset()
    overlay = data[overlay_off:] if overlay_off else b""

    payload_offset = max(
        (s.PointerToRawData + s.SizeOfRawData for s in pe.sections if s.SizeOfRawData), default=0
    )

    tls_callbacks = 0
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is not None and tls.struct.AddressOfCallBacks:
        tls_callbacks = 1  # presence is what matters for scoring

    try:
        imphash = pe.get_imphash() if imports else ""
    except Exception:
        imphash = ""

    com = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
    dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    is_dotnet = len(dirs) > com and dirs[com].VirtualAddress != 0

    security = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    table = dirs[security] if len(dirs) > security else None
    signature = authenticode.inspect(data, table.VirtualAddress, table.Size) if table else {
        "status": "absent"
    }

    return PEInfo(
        authenticode=signature,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        is_64bit=pe.OPTIONAL_HEADER.Magic == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS,
        entry_point=ep,
        sections=sections,
        imports=imports,
        ep_bytes=ep_bytes,
        header_bytes=data[:HEADER_READ],
        overlay_size=len(overlay),
        overlay_entropy=shannon(overlay),
        tls_callbacks=tls_callbacks,
        imphash=imphash,
        rich=rich.parse(data),
        is_dotnet=is_dotnet,
        payload_offset=payload_offset,
        data=data,
    )
