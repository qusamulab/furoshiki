"""APK (Android package) parser. Read-only; nothing is installed or run.

An APK is a ZIP archive. We collect what Android packers ("jiagu" /
protectors) tend to change: the DEX files, native libraries, assets, the
manifest and ZIP-level tricks such as fake encryption flags.

Every read is size-capped so a hostile archive (zip bomb) cannot exhaust
memory.
"""

from __future__ import annotations

import hashlib
import io
import zipfile
import zlib

from ...entropy import shannon
from ...errors import UnsupportedFormatError
from . import dex
from .model import ApkEntry, ApkInfo

ZIP_MAGIC = b"PK\x03\x04"
MAX_ENTRIES = 20000
MAX_TOTAL_READ = 256 * 1024 * 1024
MAX_DEX_READ = 64 * 1024 * 1024
MAX_LIB_READ = 32 * 1024 * 1024
MAX_LIBS = 64
SAMPLE_READ = 1024 * 1024  # bytes read for entropy of other entries
MANIFEST_READ = 4 * 1024 * 1024


class NotAPKError(UnsupportedFormatError):
    pass


def _read(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    try:
        with zf.open(info) as f:
            return f.read(limit)
    except (RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError, EOFError,
            ValueError, zlib.error):
        # RuntimeError: "encrypted" flag; others: corrupt / unsupported entries.
        # A broken entry is treated as empty so the rest of the APK is still analyzed.
        return b""


def is_apk(data: bytes) -> bool:
    if data[:4] != ZIP_MAGIC:
        return False
    if data.count(b"PK\x01\x02") > MAX_ENTRIES:
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return any(n == "AndroidManifest.xml" for n in zf.namelist())
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        return False


def parse(data: bytes) -> ApkInfo:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError) as e:
        raise NotAPKError(str(e)) from e

    with zf:
        infos = zf.infolist()[:MAX_ENTRIES]
        names = [i.filename for i in infos]
        if "AndroidManifest.xml" not in names:
            raise NotAPKError("no AndroidManifest.xml")

        seen: set[str] = set()
        dups: list[str] = []
        entries: list[ApkEntry] = []
        dex_infos: dict[str, dex.DexInfo] = {}
        dex_data: dict[str, bytes] = {}
        libs: dict[str, bytes] = {}
        manifest = b""

        remaining = MAX_TOTAL_READ
        for info in infos:
            name = info.filename
            if name in seen and name not in dups:
                dups.append(name)
            seen.add(name)
            if info.is_dir():
                continue
            encrypted = bool(info.flag_bits & 0x1)
            is_root_dex = "/" not in name and name.startswith("classes") and name.endswith(".dex")
            is_lib = name.startswith("lib/") and name.endswith(".so")

            if is_root_dex:
                limit = MAX_DEX_READ
            elif is_lib and len(libs) < MAX_LIBS:
                limit = MAX_LIB_READ
            elif name == "AndroidManifest.xml":
                limit = MANIFEST_READ
            else:
                limit = SAMPLE_READ
            requested = min(info.file_size, limit)
            if requested > remaining:
                raise NotAPKError("APK read budget exceeded")
            body = _read(zf, info, limit)
            remaining -= requested
            if is_root_dex:
                dex_infos[name] = dex.parse(body)
                dex_data[name] = body
            elif is_lib and len(libs) < MAX_LIBS:
                libs[name] = body
            elif name == "AndroidManifest.xml":
                manifest = body

            entries.append(ApkEntry(
                name=name, size=info.file_size, compressed_size=info.compress_size,
                encrypted_flag=encrypted, entropy=shannon(body[:SAMPLE_READ]),
                head=body[:8],
            ))

    return ApkInfo(
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        entries=entries,
        dex=dex_infos,
        dex_data=dex_data,
        native_libs=libs,
        manifest=manifest,
        duplicate_names=dups,
    )
