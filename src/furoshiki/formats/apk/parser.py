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
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from ...entropy import shannon
from ...errors import UnsupportedFormatError
from . import dex

ZIP_MAGIC = b"PK\x03\x04"
MAX_ENTRIES = 20000
MAX_DEX_READ = 64 * 1024 * 1024
MAX_LIB_READ = 32 * 1024 * 1024
MAX_LIBS = 64
SAMPLE_READ = 1024 * 1024  # bytes read for entropy of other entries
MANIFEST_READ = 4 * 1024 * 1024


class NotAPKError(UnsupportedFormatError):
    pass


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
    dex: dict[str, dex.DexInfo]  # classes*.dex at the root
    dex_data: dict[str, bytes] = field(default_factory=dict, repr=False)
    native_libs: dict[str, bytes] = field(default_factory=dict, repr=False)
    manifest: bytes = field(default=b"", repr=False)
    duplicate_names: list[str] = field(default_factory=list)

    @property
    def assets(self) -> list[ApkEntry]:
        return [e for e in self.entries if e.name.startswith("assets/")]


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
                body = _read(zf, info, MAX_DEX_READ)
                dex_infos[name] = dex.parse(body)
                dex_data[name] = body
            elif is_lib and len(libs) < MAX_LIBS:
                body = _read(zf, info, MAX_LIB_READ)
                libs[name] = body
            elif name == "AndroidManifest.xml":
                body = _read(zf, info, MANIFEST_READ)
                manifest = body
            else:
                body = _read(zf, info, SAMPLE_READ)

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
