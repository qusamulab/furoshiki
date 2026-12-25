"""Bounded reads shared by the ZIP-based application formats."""

from __future__ import annotations

import zipfile
import zlib

ZIP_MAGIC = b"PK\x03\x04"
MAX_ENTRIES = 20000
OPEN_ERRORS = (zipfile.BadZipFile, ValueError, OSError, NotImplementedError)


def may_open(data: bytes) -> bool:
    """Check the magic and entry count before zipfile builds its index."""
    return data[:4] == ZIP_MAGIC and data.count(b"PK\x01\x02") <= MAX_ENTRIES


def read_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    try:
        with zf.open(info) as f:
            return f.read(limit)
    except (
        RuntimeError,
        zipfile.BadZipFile,
        NotImplementedError,
        OSError,
        EOFError,
        ValueError,
        zlib.error,
    ):
        # RuntimeError: "encrypted" flag; others: corrupt / unsupported entries.
        # A broken entry is treated as empty so the rest of the package is still analyzed.
        return b""
