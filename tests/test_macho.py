"""Synthetic thin and universal executables. No native code is run."""

import struct

import pytest
import yara

from furoshiki import UnsupportedFormatError, analyze_bytes
from furoshiki.output import html
from furoshiki.output import yara as writer

from builders.macho import DSYM, EXECUTE, image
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


def program(**kwargs) -> bytes:
    return image(file_type=EXECUTE, **{"dynamic": True, "main": 600, **kwargs})


@pytest.mark.parametrize(
    "data,expected",
    [
        (program(), set()),
        (program(main=None, thread=0x1000 + 600), set()),
        (program(cpu=0x1000007, main=None, thread=0x1000 + 600), set()),
        (program(endian=">", main=None, thread=0x1000 + 600), set()),
        (program(dynamic=False), {"FR340"}),
        (program(main=10**6), {"FR330"}),
        (program(main=2**64 - 1), {"FR330"}),
        (program(main=None, thread=0), {"FR330"}),
        (program(prot=3), {"FR330", "FR331"}),
        (program(prot=7), {"FR320", "FR331"}),
        (program(body=b"UPX!" + bytes(1020)), {"FR302"}),
        (program(body=bytes(9000) + b"UPX!" + bytes(32)), {"FR302"}),
        (program(body=bytes(9000) + b"UPX!" + bytes(9000)), set()),
        (image(name=b"__vmp0"), {"FR350"}),
        (image(name=b"__CUSTOM", prot=3), set()),
        (image(body=b"", vsize=0x8000), {"FR321"}),
        (image(body=b"", vsize=0x8000, file_type=DSYM), set()),
    ],
)
def test_rules(data, expected):
    assert ids(analyze_bytes(data)) == expected


def test_entry_bytes_and_unknown_thread_state():
    code = bytes(range(1, 65))
    data = program(body=code + bytes(1000))
    offset = data.index(code)
    report = analyze_bytes(program(body=code + bytes(1000), main=offset))
    assert report.details["entry_bytes"] == [code[:16].hex()]
    assert report.details["load_commands"] == [4]
    odd = bytearray(program(main=None, thread=0))
    struct.pack_into("<I", odd, odd.index(struct.pack("<2I", 5, 288)) + 8, 99)
    report = analyze_bytes(bytes(odd))
    assert not report.findings and report.details["entry_bytes"] == [None]


def test_yara_hunts_for_the_same_stub():
    stub = bytes.fromhex("e2030091bf000094fe0f1ff8e20fbfa9")

    def packed(payload: bytes, **kwargs) -> bytes:
        body = b"UPX!" + payload + stub
        start = len(program(body=b"", dynamic=False))
        entry = start + 4 + len(payload)
        return program(body=body, main=entry, dynamic=False, **kwargs)

    first, second = packed(bytes(range(256)) * 8), packed(bytes(range(256)) * 16 + b"x")
    report = analyze_bytes(first)
    assert report.packers == ["UPX"] and report.verdict == "packed"
    rules = yara.compile(source=writer.render([report]))
    assert rules.match(data=first) and rules.match(data=second)
    assert not rules.match(data=program(body=bytes(500) + stub))
    # Without a known packer the entry point is ordinary code, so only the hash is used.
    assert "$ep" not in writer.render([analyze_bytes(image(hot=True))])
