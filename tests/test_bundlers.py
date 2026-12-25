"""Installer and bundler names are informational and never change the score."""

from __future__ import annotations

import json
import struct

import pytest

from furoshiki import analyze_bytes
from furoshiki.cli import main
from furoshiki.output import html

from builders.elf import PF_R, PF_X, Seg, build_elf
from builders.macho import image
from builders.pe import CODE, R, Sec, X, build_pe
from helpers import ELF_FIXTURES, PE_FIXTURES


def cookie(package: int = 40, library: bytes = b"libpython3.12.so") -> bytes:
    magic = b"MEI\x0c\x0b\x0a\x0b\x0e"
    return struct.pack(">8s4I64s", magic, package, 8, 16, 312, library)


def pe(overlay: bytes = b"", name: str = ".text") -> bytes:
    return build_pe([Sec(name, b"\x90" * 512, R | X | CODE)], overlay=overlay)


def elf(tail: bytes = b"") -> bytes:
    return build_elf([Seg(bytes(1024), PF_R | PF_X)]) + tail


@pytest.mark.parametrize(
    "data,expected",
    [
        (pe(bytes(516) + b"\xef\xbe\xad\xdeNullsoftInst" + bytes(64)), ["NSIS"]),
        (pe(bytes(100) + b"Inno Setup Setup Data (6.2.0)"), ["Inno Setup"]),
        (pe(name=".wixburn"), ["WiX Burn"]),
        (pe(b"7z\xbc\xaf\x27\x1c" + bytes(64)), ["7-Zip SFX"]),
        (pe(b";!@Install@!UTF-8!" + bytes(64)), ["7-Zip SFX"]),
        (pe(b"Rar!\x1a\x07\x01\x00" + bytes(64)), ["WinRAR SFX"]),
        (pe("NUITKA_ONEFILE_PARENT".encode("utf-16-le")), ["Nuitka"]),
        (pe(bytes(100) + cookie()), ["PyInstaller"]),
        (elf(bytes(100) + cookie()), ["PyInstaller"]),
        (elf(b"NUITKA_ONEFILE_PARENT"), ["Nuitka"]),
        (elf()[:8] + b"AI\x02" + elf()[11:], ["AppImage"]),
        (image() + bytes(100) + cookie(), ["PyInstaller"]),
    ],
)
def test_identifies(data, expected):
    report = analyze_bytes(data)
    assert report.details["bundler"] == expected and report.bundlers == expected
    assert report.packers == []


@pytest.mark.parametrize(
    "data",
    [
        pe(b"\0" + b"7z\xbc\xaf\x27\x1c"),  # not directly after the sections
        pe(b"NullsoftInst"),
        elf(cookie()[:-1]),
        elf(cookie(package=10**6)),
        elf(cookie(library=b"")),
        (PE_FIXTURES / "cli-64.upx.exe").read_bytes(),
        (ELF_FIXTURES / "ninja.elf").read_bytes(),
    ],
)
def test_ignores_weak_or_broken_markers(data):
    assert "bundler" not in analyze_bytes(data).details


def test_name_does_not_change_the_score():
    noise = bytes(range(256)) * 16
    plain = analyze_bytes(pe(bytes(16) + noise))
    named = analyze_bytes(pe(b"Rar!\x1a\x07".ljust(16, b"\0") + noise))
    assert named.bundlers and named.score == plain.score > 0


def test_output(tmp_path, capsys):
    path = tmp_path / "setup.exe"
    path.write_bytes(pe(b"Rar!\x1a\x07" + bytes(64)))
    main([str(path), "--no-color"])
    assert "PE 32-bit" in (out := capsys.readouterr().out) and "WinRAR SFX" in out
    main([str(path), "--json"])
    assert json.loads(capsys.readouterr().out)["details"]["bundler"] == ["WinRAR SFX"]
    doc = html.render([analyze_bytes(path.read_bytes())], lang="ja")
    assert "インストーラー・同梱ツール" in doc and '<span class="chip">WinRAR SFX</span>' in doc
