"""Regression tests on real (benign) PE files, plain and UPX-packed."""

from __future__ import annotations

from pathlib import Path

import pytest

from furoshiki import analyze_bytes

FIXTURES = Path(__file__).parent / "fixtures"
PLAIN = ["cli-32.exe", "cli-64.exe"]
PACKED = ["cli-32.upx.exe", "cli-64.upx.exe"]


def load(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def ids(report) -> set[str]:
    return {f.rule_id for f in report.findings}


@pytest.mark.parametrize("name", PLAIN)
def test_plain_launcher_is_clean(name):
    r = analyze_bytes(load(name))
    assert r.verdict == "clean"
    assert r.score == 0, r.findings


@pytest.mark.parametrize("name", PACKED)
def test_upx_packed_launcher_is_detected(name):
    r = analyze_bytes(load(name))
    assert r.verdict == "packed"
    assert r.packers == ["UPX"]
    assert {"FR001", "FR002", "FR003", "FR010", "FR031"} <= ids(r)


def tamper(data: bytes) -> bytes:
    """Mimic a common evasion: rename UPX sections and wipe the UPX! marker."""
    d = bytearray(data)
    for old, new in [(b"UPX0\x00", b".text"), (b"UPX1\x00", b".data"),
                     (b"UPX!", b"\x00" * 4)]:
        i = d.find(old)
        while i != -1 and i < 0x400:
            d[i:i + len(new)] = new
            i = d.find(old, i + 1)
    return bytes(d)


@pytest.mark.parametrize("name", PACKED)
def test_tampered_upx_still_detected(name):
    r = analyze_bytes(tamper(load(name)))
    assert "FR001" not in ids(r) and "FR003" not in ids(r)
    assert r.verdict == "packed"


@pytest.mark.parametrize("name", PACKED)
def test_heuristics_alone_flag_tampered_upx(name):
    """Without any signature (section name, marker, EP stub) it is still packed."""
    r = analyze_bytes(tamper(load(name)))
    heuristic = sum(f.score for f in r.findings if f.packer is None)
    assert heuristic >= 60, r.findings
