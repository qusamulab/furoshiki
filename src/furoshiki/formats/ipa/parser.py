"""iOS application package (IPA) parser. Read-only; nothing is installed or run.

An IPA is a ZIP archive with one application bundle under ``Payload/``. Every
read is size-capped. Code is read first, so a package that exceeds the total
budget loses resource samples before it loses binaries.
"""

from __future__ import annotations

import hashlib
import io
import plistlib
import re
import zipfile

from ...entropy import shannon
from ...errors import UnsupportedFormatError
from ..macho import FAT, THIN, magic
from ..macho import parse as parse_macho
from ..zipfiles import MAX_ENTRIES, OPEN_ERRORS, may_open, read_entry
from .model import Binary, IpaInfo, Resource

MAX_TOTAL_READ = 256 * 1024 * 1024
MAX_BINARY_READ = 128 * 1024 * 1024
MAX_PLIST_READ = 1024 * 1024
MAX_EMBEDDED = 128
SAMPLE_READ = 1024 * 1024
MIN_RESOURCE = 32 * 1024  # smaller files are not sampled

APP = re.compile(r"Payload/[^/]+\.app/")
# Frameworks/Name.framework/Name, PlugIns/Name.appex/Name and loose libraries
EMBEDDED = re.compile(r"(?:.*/)?(?:([^/]+)\.(?:framework|appex|app)/\1|[^/]+\.dylib)")


class NotIPAError(UnsupportedFormatError):
    pass


def _app_folder(names: list[str]) -> str | None:
    """The bundle that holds an Info.plist. Ignore stray files under Payload/."""
    for name in names:
        match = APP.match(name)
        if match and name == match[0] + "Info.plist":
            return match[0]
    return None


def is_ipa(data: bytes) -> bool:
    if not may_open(data):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return _app_folder(zf.namelist()) is not None
    except OPEN_ERRORS:
        return False


def _plist(data: bytes) -> dict:
    try:
        value = plistlib.loads(data)
    except Exception:  # untrusted input; plistlib raises many unrelated types
        return {}
    return value if isinstance(value, dict) else {}


def _binary(path: str, data: bytes) -> Binary:
    try:
        return Binary(path, parse_macho(data))
    except UnsupportedFormatError:
        return Binary(path, None)


def parse(data: bytes) -> IpaInfo:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except OPEN_ERRORS as e:
        raise NotIPAError(str(e)) from e

    with zf:
        # The last entry wins for duplicate names, as in zipfile.
        entries = {i.filename: i for i in zf.infolist()[:MAX_ENTRIES] if not i.is_dir()}
        app = _app_folder(list(entries))
        if app is None:
            raise NotIPAError("no Payload/*.app/Info.plist")
        info = IpaInfo(hashlib.sha256(data).hexdigest(), app, None, entries=len(entries))
        remaining = MAX_TOTAL_READ

        def read(name: str, limit: int, *, whole: bool = True) -> bytes | None:
            """None if the entry does not fit. A truncated binary would look corrupt."""
            nonlocal remaining
            size = entries[name].file_size
            if (whole and size > limit) or min(size, limit) > remaining:
                info.skipped.append(name)
                return None
            remaining -= min(size, limit)
            return read_entry(zf, entries[name], limit)

        plist = _plist(read(app + "Info.plist", MAX_PLIST_READ) or b"")
        executable = plist.get("CFBundleExecutable")
        if not isinstance(executable, str) or not executable:
            executable = app.split("/")[1].removesuffix(".app")
        info.executable = app + executable
        bundle_id = plist.get("CFBundleIdentifier")
        info.bundle_id = bundle_id if isinstance(bundle_id, str) else None
        info.fairplay = any(n.startswith(app + "SC_Info/") for n in entries)

        if info.executable in entries:
            body = read(info.executable, MAX_BINARY_READ)
            if body is not None:
                info.main = _binary(info.executable, body)

        inside = [n for n in entries if n.startswith(app) and n != info.executable]
        code = [n for n in inside if EMBEDDED.fullmatch(n[len(app) :])]
        for name in code[:MAX_EMBEDDED]:
            body = read(name, MAX_BINARY_READ)
            if body is not None and (magic(body) in THIN or magic(body) in FAT):
                info.embedded.append(_binary(name, body))
        info.skipped += code[MAX_EMBEDDED:]

        for name in sorted(set(inside) - set(code)):
            size = entries[name].file_size
            if size < MIN_RESOURCE:
                continue
            body = read(name, SAMPLE_READ, whole=False)
            if body is not None:
                info.resources.append(Resource(name, size, shannon(body)))
    return info
