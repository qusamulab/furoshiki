"""Build minimal, inert APK-shaped ZIPs and DEX headers for tests."""

from __future__ import annotations

import io
import struct
import warnings
import zipfile
import zlib


def build_dex(class_defs: int = 50, extra: bytes = b"", version: bytes = b"035") -> bytes:
    body = bytearray(0x70) + extra
    body[0:8] = b"dex\n" + version + b"\x00"
    struct.pack_into("<I", body, 32, len(body))
    struct.pack_into("<I", body, 36, 0x70)
    struct.pack_into("<I", body, 40, 0x12345678)
    struct.pack_into("<I", body, 96, class_defs)
    struct.pack_into("<I", body, 8, zlib.adler32(bytes(body[12:])) & 0xFFFFFFFF)
    return bytes(body)


DEFAULT_MANIFEST = b"\x03\x00\x08\x00" + "com.example.app".encode("utf-16-le")


def build_apk(files: dict[str, bytes] | list[tuple[str, bytes]],
              encrypted: set[str] = frozenset(), manifest: bytes = DEFAULT_MANIFEST) -> bytes:
    items = list(files.items()) if isinstance(files, dict) else list(files)
    if not any(n == "AndroidManifest.xml" for n, _ in items) and manifest is not None:
        items.insert(0, ("AndroidManifest.xml", manifest))
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # duplicate names are intentional in some tests
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in items:
                zi = zipfile.ZipInfo(name)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(zi, data)
    out = bytearray(buf.getvalue())
    for name in encrypted:
        _set_encrypted_flag(out, name.encode())
    return bytes(out)


def _set_encrypted_flag(buf: bytearray, name: bytes) -> None:
    """zipfile clears flag bit 0 on write, so patch local + central headers."""
    # (signature, offset of flags, offset of name length, offset of file name)
    for sig, flags_at, nlen_at, name_at in ((b"PK\x03\x04", 6, 26, 30),
                                            (b"PK\x01\x02", 8, 28, 46)):
        i = buf.find(sig)
        while i != -1:
            (nlen,) = struct.unpack_from("<H", buf, i + nlen_at)
            if bytes(buf[i + name_at:i + name_at + nlen]) == name:
                (flags,) = struct.unpack_from("<H", buf, i + flags_at)
                struct.pack_into("<H", buf, i + flags_at, flags | 0x1)
            i = buf.find(sig, i + 4)
