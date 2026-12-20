"""Synthetic thin and universal executables. No native code is run."""

import struct

import pytest
import yara

from furoshiki import UnsupportedFormatError, analyze_bytes
from furoshiki.output import html
from furoshiki.output import yara as writer

from helpers import ids


def image(cpu=0x100000C, endian="<", wide=True, hot=False):
    header = 32 if wide else 28
    cmd = 72 if wide else 56
    body = bytes(range(256)) * 4 if hot else bytes(1024)
    magic = 0xFEEDFACF if wide else 0xFEEDFACE
    flags = 7 if hot else 5
    prefix = struct.pack(endian + "7I", magic, cpu, 0, 2, 2, cmd + 24, 0).ljust(header, b"\0")
    start = header + cmd + 24
    segment = struct.pack(
        endian + ("II16s4Q4I" if wide else "II16s8I"),
        25 if wide else 1,
        cmd,
        b"__TEXT",
        4096,
        1024,
        start,
        1024,
        7,
        flags,
        0,
        0,
    )
    crypt = struct.pack(endian + "6I", 44, 24, start, 1024, int(hot), 0)
    return prefix + segment + crypt + body


@pytest.mark.parametrize("wide", [True, False])
@pytest.mark.parametrize("endian", ["<", ">"])
def test_thin(wide, endian):
    report = analyze_bytes(image(7, endian, wide))
    assert report.format == "macho" and report.score == 0
    assert report.details["bits"] == [64 if wide else 32]
    assert report.regions[0].name == "__TEXT"
    assert report.regions[0].perms == "R-X"


@pytest.mark.parametrize("wide", [True, False])
def test_universal(wide):
    first, second = image(hot=True), image(0x1000007, hot=True)
    layout = ">IIQQII" if wide else ">IIIII"
    start = 8 + struct.calcsize(layout) * 2
    fat = struct.pack(">II", 0xCAFEBABF if wide else 0xCAFEBABE, 2)
    for cpu, offset in ((0x100000C, start), (0x1000007, start + len(first))):
        fat += struct.pack(layout, cpu, 0, offset, len(first), 0, *([0] if wide else []))
    data = fat + first + second
    report = analyze_bytes(data)
    assert report.details["universal"]
    assert report.details["architectures"] == ["arm64", "x86_64"]
    assert ids(report) == {"FR301", "FR310", "FR320"}
    assert report.score == 70
    assert "arm64:__TEXT" in html.render([report])
    assert yara.compile(source=writer.render([report])).match(data=data)


@pytest.mark.parametrize(
    "data",
    [
        image()[:-1],
        image()[:31],
        bytes.fromhex("cafebabe00000020"),
        image()[:36] + bytes(4) + image()[40:],
    ],
)
def test_invalid_bounds(data):
    with pytest.raises(UnsupportedFormatError):
        analyze_bytes(data)


def test_arm64_variants_preserve_subtype_without_feature_flags():
    data = bytearray(image())
    for subtype, name in [(0x80000002, "arm64e"), (0x8000000C, "arm64e.x1")]:
        struct.pack_into("<I", data, 8, subtype)
        assert analyze_bytes(bytes(data)).details["architectures"] == [name]
