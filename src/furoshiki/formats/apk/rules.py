"""Heuristic rules for APK files (rule IDs FR2xx)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import PurePosixPath

from ...errors import UnsupportedFormatError
from ...report import Finding
from ..elf import ELF
from . import signatures as sig
from .dex import DEX_MAGIC
from .parser import ApkInfo

ApkRule = Callable[[ApkInfo], list[Finding]]

OPAQUE_ENTROPY = 7.9  # encrypted payloads sit very close to 8.0
OPAQUE_MIN_SIZE = 32 * 1024
STUB_MAX_CLASSES = 10
STUB_PAYLOAD_MIN = 100 * 1024
PACKED_LIB_SCORE = 60


def protector_files(info: ApkInfo) -> list[Finding]:
    found: dict[str, list[str]] = {}
    for e in info.entries:
        if not (e.name.startswith("lib/") or e.name.startswith("assets/")):
            continue
        name = sig.match_file(e.basename)
        if name:
            found.setdefault(name, []).append(e.name)
    return [Finding("FR201", "Known protector file", 45,
                    f"{name}: {', '.join(paths[:4])}{' ...' if len(paths) > 4 else ''}",
                    packer=name)
            for name, paths in found.items()]


def stub_application(info: ApkInfo) -> list[Finding]:
    out = []
    for cls, name in sig.STUB_CLASSES.items():
        descriptor = b"L" + cls.replace(".", "/").encode() + b";"
        where = [n for n, d in info.dex_data.items() if descriptor in d]
        if cls.encode("utf-16-le") in info.manifest or cls.encode() in info.manifest:
            where.append("AndroidManifest.xml")
        if where:
            out.append(Finding("FR202", "Protector stub Application class", 45,
                               f"{name}: {cls} in {', '.join(where)}", packer=name))
    return out


def dex_integrity(info: ApkInfo) -> list[Finding]:
    main = info.dex.get("classes.dex")
    if main is None:
        return [Finding("FR210", "No classes.dex", 35,
                        "main DEX missing (code loaded from elsewhere at runtime)")]
    out = []
    bad = [n for n, d in sorted(info.dex.items()) if not d.valid]
    if bad:
        out.append(Finding("FR210", "Invalid DEX header", 35,
                           f"{', '.join(bad)} not a DEX file (likely encrypted)"))
    mismatched = [n for n, d in sorted(info.dex.items()) if d.valid and not d.checksum_ok]
    if mismatched:
        out.append(Finding("FR211", "DEX checksum mismatch", 15,
                           f"{', '.join(mismatched)} (modified after build)"))
    return out


def _opaque_assets(info: ApkInfo) -> list:
    return [e for e in info.assets
            if e.size >= OPAQUE_MIN_SIZE and e.entropy >= OPAQUE_ENTROPY
            and PurePosixPath(e.name).suffix.lower() not in sig.COMPRESSED_EXTS]


def stub_dex(info: ApkInfo) -> list[Finding]:
    """A near-empty main DEX next to a large opaque payload is the classic shell."""
    main = info.dex.get("classes.dex")
    if main is None or not main.valid or main.class_defs > STUB_MAX_CLASSES:
        return []
    payload = sum(e.size for e in _opaque_assets(info))
    payload += sum(len(b) for b in info.native_libs.values())
    if payload < STUB_PAYLOAD_MIN:
        return []
    return [Finding("FR212", "Stub-sized classes.dex", 25,
                    f"only {main.class_defs} classes, {payload // 1024} KiB of opaque "
                    "assets / native code")]


def opaque_assets(info: ApkInfo) -> list[Finding]:
    hits = _opaque_assets(info)
    if not hits:
        return []
    detail = ", ".join(f"{e.name} ({e.size // 1024} KiB, H={e.entropy:.2f})" for e in hits[:4])
    if len(hits) > 4:
        detail += f" ... (+{len(hits) - 4})"
    return [Finding("FR220", "Encrypted-looking assets", 15, detail)]


def hidden_code(info: ApkInfo) -> list[Finding]:
    hits = [e.name for e in info.entries
            if not (e.name.startswith("classes") and "/" not in e.name)
            and (e.head.startswith(DEX_MAGIC)
                 or PurePosixPath(e.name).suffix.lower() in {".dex", ".odex", ".apk"})]
    if not hits:
        return []
    return [Finding("FR221", "Embedded DEX / APK outside the main code", 15,
                    ", ".join(hits[:5]) + (" ..." if len(hits) > 5 else ""))]


def packed_native_libs(info: ApkInfo) -> list[Finding]:
    """Run the ELF rules on every bundled lib/**/*.so."""
    out = []
    for name, data in sorted(info.native_libs.items()):
        if not ELF.matches(data):
            continue
        try:
            findings = ELF.analyze(data).findings
        except UnsupportedFormatError:
            continue
        score = sum(f.score for f in findings)
        if score >= PACKED_LIB_SCORE:
            packers = sorted({f.packer for f in findings if f.packer})
            out.append(Finding("FR230", "Packed native library", 20,
                               f"{name} scored {min(score, 100)} as ELF"
                               + (f" [{', '.join(packers)}]" if packers else ""),
                               packer=packers[0] if packers else None))
    return out


def zip_tricks(info: ApkInfo) -> list[Finding]:
    out = []
    enc = [e.name for e in info.entries if e.encrypted_flag]
    if enc:
        out.append(Finding("FR240", "ZIP entries flagged as encrypted", 20,
                           f"{len(enc)} entries, e.g. {enc[0]} (Android ignores the flag; "
                           "used to break analysis tools)"))
    if info.duplicate_names:
        out.append(Finding("FR241", "Duplicate ZIP entry names", 10,
                           ", ".join(info.duplicate_names[:5])))
    return out


APK_RULES: list[ApkRule] = [
    protector_files,
    stub_application,
    dex_integrity,
    stub_dex,
    opaque_assets,
    hidden_code,
    packed_native_libs,
    zip_tricks,
]
