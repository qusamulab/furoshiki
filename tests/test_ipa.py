"""iOS application packages. All samples are synthetic."""

from __future__ import annotations

import random

import pytest
import yara

from furoshiki import UnsupportedFormatError, analyze_bytes
from furoshiki.cli import main
from furoshiki.formats.ipa import is_ipa, parse, parser
from furoshiki.output import html
from furoshiki.output import yara as writer
from furoshiki.scan import ScanOptions, scan_data

from builders.apk import build_apk
from builders.ipa import build_ipa
from builders.macho import DYLIB, EXECUTE, image
from helpers import ids

NOISE = random.Random(1).randbytes(64 * 1024)


def program(**kwargs) -> bytes:
    return image(file_type=EXECUTE, **{"dynamic": True, "main": 600, **kwargs})


GOOD = program()
PACKED = program(body=b"UPX!" + NOISE, dynamic=False)
ENCRYPTED = image(hot=True, prot=5, body=NOISE)  # active cryptid, high entropy


@pytest.mark.parametrize("binary_plist", [True, False])
def test_clean_app(binary_plist):
    data = build_ipa(
        {
            "Demo": GOOD,
            "Frameworks/Lib.framework/Lib": image(),
            "Frameworks/libswift.dylib": image(),
            "PlugIns/Share.appex/Share": GOOD,
            "Frameworks/Lib.framework/Info.plist": b"x",
            "Assets.car": NOISE,
            "text.json": bytes(64 * 1024),
        },
        binary_plist=binary_plist,
    )
    report = analyze_bytes(data)
    assert report.format == "ipa" and report.score == 0
    assert report.regions[0].name == "__TEXT"
    d = report.details
    assert d["bundle_id"] == "com.example.demo" and d["executable"] == "Payload/Demo.app/Demo"
    assert d["embedded_binaries"] == 3 and d["architectures"] == ["arm64"]
    assert not d["app_store_encryption"] and "not_read" not in d


@pytest.mark.parametrize(
    "files,expected",
    [
        ({"Demo": PACKED}, {"FR302", "FR310", "FR340"}),
        ({"Demo": GOOD, "Frameworks/X.framework/X": PACKED}, {"FR410"}),
        ({"Demo": GOOD, "Frameworks/x.dylib": PACKED}, {"FR410"}),
        ({"Demo": GOOD, "payload.bin": NOISE}, {"FR420"}),
        ({"Demo": GOOD, "photo.png": NOISE, "small.bin": NOISE[:1024]}, set()),
        ({}, {"FR401"}),
        ({"Demo": NOISE}, {"FR401"}),
        ({"Demo": ENCRYPTED}, {"FR301", "FR310"}),
        ({"Demo": ENCRYPTED, "SC_Info/Demo.sinf": b"x"}, set()),
        ({"Demo": PACKED, "SC_Info/Demo.sinf": b"x"}, {"FR302", "FR310", "FR340"}),
    ],
)
def test_rules(files, expected):
    report = analyze_bytes(build_ipa(files))
    assert ids(report) == expected
    if "FR302" in expected or "FR410" in expected:
        assert report.packers == ["UPX"]


def test_packed_main_executable_is_packed():
    assert analyze_bytes(build_ipa({"Demo": PACKED})).verdict == "packed"


def test_app_store_encryption_is_reported():
    report = analyze_bytes(build_ipa({"Demo": ENCRYPTED, "SC_Info/Demo.sinf": b"x"}))
    assert report.details["app_store_encryption"] is True


@pytest.mark.parametrize("plist", [b"", b"<plist>", b"bplist00" + bytes(40), b"[]"])
def test_unreadable_plist_falls_back_to_the_bundle_name(plist):
    report = analyze_bytes(build_ipa({"Demo": GOOD}, plist=plist))
    assert report.score == 0 and report.details["bundle_id"] is None


def test_other_archives_are_not_ipa():
    assert not is_ipa(build_apk({"classes.dex": b""}))
    assert not is_ipa(build_ipa({"Demo": GOOD})[:-30])
    with pytest.raises(UnsupportedFormatError):
        parse(build_apk({}))


def test_limits_skip_entries_without_guessing(monkeypatch):
    data = build_ipa({"Demo": GOOD, "a.bin": NOISE, "x.dylib": image(file_type=DYLIB)})
    monkeypatch.setattr(parser, "MAX_BINARY_READ", 100)
    report = analyze_bytes(data)
    assert ids(report) == {"FR420"} and report.details["not_read"] == 2
    monkeypatch.undo()
    monkeypatch.setattr(parser, "MAX_TOTAL_READ", 8 * 1024)
    report = analyze_bytes(data)
    assert report.score == 0 and report.details["not_read"] == 1


def test_outputs_and_archive_mode(tmp_path, capsys):
    data = build_ipa({"Demo": PACKED})
    report = analyze_bytes(data)
    assert yara.compile(source=writer.render([report])).match(data=data)
    doc = html.render([report], lang="ja")
    assert "UPX識別子" in doc and "IPA arm64" in doc
    # An IPA is one application, even when archive members are requested.
    assert [r.format for r in scan_data(data, "a.ipa", ScanOptions(archives=True))] == ["ipa"]
    path = tmp_path / "demo.ipa"
    path.write_bytes(data)
    assert main([str(path), "--no-color", "-v", "--fail-score", "60"]) == 2
    assert "IPA arm64" in capsys.readouterr().out
