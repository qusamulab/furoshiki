"""One layer of bounded in-memory archive reads. Member names are labels only."""

from __future__ import annotations

import gzip
import io
import stat
import tarfile
import zipfile
import zlib
from collections.abc import Iterator
from pathlib import PurePosixPath

MAX_MEMBERS = 512
MAX_MEMBER = 32 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024


def _label(name: str, seen: set[str]) -> str:
    path = PurePosixPath(name.replace("\\", "/"))
    if (
        not name.isprintable()
        or "!/" in name
        or path.is_absolute()
        or ".." in path.parts
        or not path.parts
        or len(name) > 1024
        or ":" in name
        or str(path) in seen
    ):
        raise ValueError("unsafe or duplicate archive member name")
    seen.add(str(path))
    return str(path)


def _check(index: int, size: int, remaining: int) -> int:
    if index >= MAX_MEMBERS or not 0 <= size <= min(MAX_MEMBER, remaining):
        raise ValueError("archive member count or size limit exceeded")
    return remaining - size


def members(data: bytes) -> Iterator[tuple[str, bytes]]:
    seen: set[str] = set()
    left = MAX_TOTAL
    try:
        if data.startswith(b"PK"):
            if data.count(b"PK\x01\x02") > MAX_MEMBERS:
                raise ValueError("archive member count limit exceeded")
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                if len(archive.filelist) > MAX_MEMBERS:
                    raise ValueError("archive member count limit exceeded")
                for i, info in enumerate(archive.filelist):
                    if info.is_dir() or stat.S_ISLNK(info.external_attr >> 16):
                        continue
                    left = _check(i, info.file_size, left)
                    name = _label(info.filename, seen)
                    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                        raise ValueError("unsupported ZIP compression")
                    yield name, archive.read(info)
            return
        if data.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                data = gz.read(MAX_TOTAL + 1)
            if len(data) > MAX_TOTAL:
                raise ValueError("expanded TAR size limit exceeded")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for i, entry in enumerate(tar):
                left = _check(i, entry.size, left)
                if not entry.isfile() or entry.sparse is not None:
                    continue
                name = _label(entry.name, seen)
                stream = tar.extractfile(entry)
                if stream is not None:
                    with stream:
                        yield name, stream.read(entry.size)
    except (
        zipfile.BadZipFile,
        tarfile.TarError,
        EOFError,
        gzip.BadGzipFile,
        RuntimeError,
        zlib.error,
        OverflowError,
    ) as exc:
        raise ValueError(f"invalid or unsupported archive: {exc}") from exc


def is_archive(data: bytes, name: str) -> bool:
    return (
        data.startswith((b"PK", b"\x1f\x8b"))
        or data[257:262] == b"ustar"
        or name.lower().endswith((".tar", ".tar.gz", ".tgz", ".zip"))
    )
