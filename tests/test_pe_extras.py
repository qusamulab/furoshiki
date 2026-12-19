"""Rich header, imphash and .NET obfuscator detection."""

from __future__ import annotations

import struct

from furoshiki import analyze_bytes
from furoshiki.formats.pe import rich
from furoshiki.formats.pe.model import PEInfo, Section

from builders.pe import CODE, R, Sec, X, build_pe
from helpers import PE_FIXTURES as FIXTURES
from helpers import evaluate_pe as evaluate


def ids(report) -> set[str]:
    return {f.rule_id for f in report.findings}


# --- Rich header -----------------------------------------------------------

def test_rich_header_valid_on_real_samples():
    for name in ["cli-32.exe", "cli-64.exe", "cli-32.upx.exe", "cli-64.upx.exe"]:
        r = rich.parse((FIXTURES / name).read_bytes())
        assert r is not None and r.valid, name
        assert len(r.entries) > 0


def test_rich_header_tamper_detected():
    data = bytearray((FIXTURES / "cli-64.exe").read_bytes())
    hdr = rich.parse(bytes(data))
    # flip the build number of the first entry (still XOR-encoded on disk)
    first = hdr.offset + 16
    (v,) = struct.unpack_from("<I", data, first)
    struct.pack_into("<I", data, first, v ^ 0x1)

    tampered = rich.parse(bytes(data))
    assert tampered is not None and not tampered.valid

    report = analyze_bytes(bytes(data))
    assert "FR080" in ids(report)
    assert report.details["rich_valid"] is False


def test_no_rich_header():
    pe = build_pe([Sec(".text", b"\x90" * 0x400, R | X | CODE)])
    assert rich.parse(pe) is None
    assert analyze_bytes(pe).details["rich_valid"] is None


# --- imphash ---------------------------------------------------------------

def test_imphash_reported_and_changes_when_packed():
    plain = analyze_bytes((FIXTURES / "cli-64.exe").read_bytes())
    packed = analyze_bytes((FIXTURES / "cli-64.upx.exe").read_bytes())
    assert len(plain.details["imphash"]) == 32 and len(packed.details["imphash"]) == 32
    assert plain.details["imphash"] != packed.details["imphash"]


# --- .NET obfuscators ------------------------------------------------------

def dotnet_info(blob: bytes, is_dotnet: bool = True) -> PEInfo:
    text = Section(".text", 0x2000, 0x1000, 0x1000, R | X | CODE, 5.5)
    return PEInfo(sha256="0" * 64, size=0x3000, is_64bit=False, entry_point=0x2000,
                  sections=[text], imports={"mscoree.dll": ["_CorExeMain"]},
                  is_dotnet=is_dotnet, data=blob)


def test_confuserex_detected():
    r = evaluate(dotnet_info(b"\x00<Module>\x00ConfusedByAttribute\x00"))
    assert r.packers == ["ConfuserEx"]
    assert "FR090" in ids(r)
    assert r.verdict == "suspicious"


def test_multiple_obfuscators_deduplicated():
    r = evaluate(dotnet_info(b"BabelAttribute\x00BabelObfuscatorAttribute\x00AgileDotNetRT"))
    assert r.packers == ["Agile.NET", "Babel"]
    assert sum(1 for f in r.findings if f.rule_id == "FR090") == 2


def test_markers_ignored_for_native_binaries():
    r = evaluate(dotnet_info(b"ConfusedByAttribute", is_dotnet=False))
    assert "FR090" not in ids(r)


def test_plain_dotnet_assembly_is_clean():
    r = evaluate(dotnet_info(b"\x00<Module>\x00System.Runtime\x00"))
    assert r.verdict == "clean", r.findings


# --- new section names -----------------------------------------------------

def test_new_packer_section_names():
    pe = build_pe([
        Sec(".text", b"\x90" * 0x400, R | X | CODE),
        Sec(".RLPack", b"\x90" * 0x400, R),
    ])
    r = analyze_bytes(pe)
    assert "RLPack" in r.packers


def test_dotnet_flag_from_com_descriptor():
    pe = bytearray(build_pe([Sec(".text", b"\x00ConfusedByAttribute\x00".ljust(0x400, b"\x00"),
                                 R | X | CODE)]))
    # data directory 14 (COM descriptor): e_lfanew + PE sig + file header + 96
    off = 0x80 + 4 + 20 + 96 + 14 * 8
    struct.pack_into("<II", pe, off, 0x1000, 0x48)
    r = analyze_bytes(bytes(pe))
    assert r.details["dotnet"]
    assert r.packers == ["ConfuserEx"]
