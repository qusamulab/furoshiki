"""ELF support: real ninja binary (plain / UPX) plus synthetic edge cases."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from furoshiki import analyze_bytes
from furoshiki.cli import main
from furoshiki.elf import parse

from elf_builder import PF_R, PF_W, PF_X, PT_DYNAMIC, PT_INTERP, Seg, build_elf

FIXTURES = Path(__file__).parent / "fixtures"
rng = random.Random(7)


def noise(n: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n))


def code(n: int) -> bytes:
    return (b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3" + b"\x00" * 24) * (n // 32)


def ids(r) -> set[str]:
    return {f.rule_id for f in r.findings}


# --- real samples ----------------------------------------------------------

def test_real_ninja_is_clean():
    r = analyze_bytes((FIXTURES / "ninja.elf").read_bytes())
    assert r.format == "elf"
    assert r.score == 0, r.findings
    assert r.details["interp"] == "/lib64/ld-linux-x86-64.so.2"


def test_real_ninja_upx_is_packed():
    r = analyze_bytes((FIXTURES / "ninja.upx.elf").read_bytes())
    assert r.verdict == "packed" and r.packers == ["UPX"]
    assert {"FR101", "FR102", "FR110", "FR131", "FR140"} <= ids(r)


def test_real_ninja_upx_without_markers_still_packed():
    data = (FIXTURES / "ninja.upx.elf").read_bytes()
    data = data.replace(b"UPX!", b"\x00" * 4).replace(
        b"$Info: This file is packed with the UPX", b"\x00" * 39)
    r = analyze_bytes(data)
    assert "FR101" not in ids(r)
    assert r.packers == []
    assert r.verdict == "packed", r.findings


# --- parser ----------------------------------------------------------------

@pytest.mark.parametrize("is64,little", [(True, True), (False, True), (True, False), (False, False)])
def test_parser_handles_class_and_endianness(is64, little):
    elf = build_elf([Seg(code(0x400), PF_R | PF_X)], is64=is64, little=little, entry_offset=4)
    info = parse(elf)
    assert info.is_64bit == is64 and info.little_endian == little
    assert len(info.loads) == 1 and info.loads[0].executable
    assert info.ep_segment() is info.loads[0]


def test_interp_is_read():
    elf = build_elf([Seg(b"/lib/ld-musl-x86_64.so.1\x00", PF_R, PT_INTERP),
                     Seg(code(0x400), PF_R | PF_X)], entry_seg=1)
    assert parse(elf).interp == "/lib/ld-musl-x86_64.so.1"


# --- rules -----------------------------------------------------------------

def test_normal_static_exec_is_clean():
    elf = build_elf([Seg(code(0x2000), PF_R | PF_X), Seg(b"\x00" * 0x200, PF_R | PF_W, memsz=0x400)])
    assert analyze_bytes(elf).verdict == "clean"


def test_normal_pie_is_clean():
    elf = build_elf([Seg(b"/lib64/ld-linux-x86-64.so.2\x00", PF_R, PT_INTERP),
                     Seg(code(0x2000), PF_R | PF_X),
                     Seg(b"\x00" * 0x100, PF_R | PF_W, PT_DYNAMIC)], entry_seg=1, e_type=3)
    r = analyze_bytes(elf)
    assert "FR140" not in ids(r) and r.verdict == "clean"


def test_generic_packer_shape():
    elf = build_elf([Seg(noise(0x3000), PF_R | PF_W | PF_X, memsz=0x20000)],
                    e_type=3, shnum=0)
    r = analyze_bytes(elf)
    assert {"FR102", "FR110", "FR121", "FR130", "FR131", "FR140"} <= ids(r)
    assert r.verdict == "packed"


def test_entry_point_outside_segments():
    elf = build_elf([Seg(code(0x400), PF_R | PF_X)], entry_offset=0x100000)
    assert "FR120" in ids(analyze_bytes(elf))


def test_entry_point_in_non_executable_segment():
    elf = build_elf([Seg(code(0x400), PF_R)])
    assert "FR122" in ids(analyze_bytes(elf))


def test_section_header_table_out_of_bounds():
    elf = build_elf([Seg(code(0x400), PF_R | PF_X)], shnum=30, shoff=0x7FFFFFF0)
    assert "FR103" in ids(analyze_bytes(elf))


def test_truncated_program_headers_do_not_crash():
    elf = build_elf([Seg(code(0x400), PF_R | PF_X)])
    r = analyze_bytes(elf[:70])
    assert r.format == "elf"


# --- CLI -------------------------------------------------------------------

def test_cli_scans_mixed_directory(tmp_path, capsys):
    (tmp_path / "a.elf").write_bytes((FIXTURES / "ninja.upx.elf").read_bytes())
    (tmp_path / "b.exe").write_bytes((FIXTURES / "cli-64.exe").read_bytes())
    assert main([str(tmp_path), "--json"]) == 0
    recs = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert {(r["format"], r["verdict"]) for r in recs} == {("elf", "packed"), ("pe", "clean")}
