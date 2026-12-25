"""Synthetic thin and universal executables. No native code is run."""

import struct

import pytest
import yara

from furoshiki import UnsupportedFormatError, analyze_bytes
from furoshiki.output import html
from furoshiki.output import yara as writer

from builders.macho import image
from helpers import ids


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
