from __future__ import annotations

import json
import random

import pytest

from furoshiki import analyze_bytes
from furoshiki.cli import main
from furoshiki.entropy import shannon
from furoshiki.model import PEInfo, Section
from furoshiki.analyzer import evaluate
from furoshiki.errors import UnsupportedFormatError
from furoshiki.pe import NotPEError
from furoshiki.signatures import match_ep

from pe_builder import CODE, R, W, X, Sec, build_pe

rng = random.Random(1234)


def noise(n: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n))


def low_entropy(n: int) -> bytes:
    return (b"\x55\x8b\xec\x83\xec\x10\x33\xc0\x5d\xc3" + b"\x00" * 22) * (n // 32)


UPX_X86_EP = bytes.fromhex("60 BE 00 10 40 00 8D BE 00 00 FF FF") + b"\x57" * 20


def rule_ids(report) -> set[str]:
    return {f.rule_id for f in report.findings}


# --- entropy / signatures -------------------------------------------------

def test_entropy_bounds():
    assert shannon(b"") == 0.0
    assert shannon(b"A" * 100) == 0.0
    assert shannon(bytes(range(256)) * 4) == pytest.approx(8.0)


def test_ep_signature_wildcards_and_bitness():
    assert [s.packer for s in match_ep(UPX_X86_EP, is_64bit=False)] == ["UPX"]
    assert match_ep(UPX_X86_EP, is_64bit=True) == []
    assert match_ep(b"\x55\x8b\xec", is_64bit=False) == []


# --- end-to-end on synthetic PEs -------------------------------------------

def test_normal_binary_is_clean():
    pe = build_pe([
        Sec(".text", low_entropy(0x2000), R | X | CODE),
        Sec(".rdata", low_entropy(0x800), R),
        Sec(".data", b"\x00" * 0x400, R | W),
    ])
    r = analyze_bytes(pe)
    assert r.verdict == "clean", r.findings
    assert r.packers == []


def test_upx_like_binary_is_packed():
    body = UPX_X86_EP + noise(0x4000)
    pe = build_pe([
        Sec("UPX0", b"", R | W | X | CODE, vsize=0x10000),
        Sec("UPX1", body, R | W | X | CODE),
        Sec(".rsrc", low_entropy(0x400), R | W),
    ], ep_section=1, header_extra=b"UPX!")
    r = analyze_bytes(pe)
    assert r.verdict == "packed"
    assert r.packers == ["UPX"]
    assert {"FR001", "FR002", "FR003", "FR010", "FR021", "FR030", "FR031"} <= rule_ids(r)
    assert r.score == 100


def test_unknown_packer_detected_by_heuristics_only():
    pe = build_pe([
        Sec(".text", low_entropy(0x1000), R | X | CODE),
        Sec("\x01\x02", noise(0x6000), R | W | X),
    ], ep_section=1)
    r = analyze_bytes(pe)
    assert r.packers == []
    assert r.verdict == "packed", (r.score, r.findings)
    assert {"FR010", "FR021", "FR022", "FR050"} <= rule_ids(r)


def test_compressed_rsrc_alone_is_not_flagged():
    pe = build_pe([
        Sec(".text", low_entropy(0x2000), R | X | CODE),
        Sec(".rsrc", noise(0x3000), R),
    ])
    r = analyze_bytes(pe)
    assert r.verdict == "clean", (r.score, r.findings)


def test_high_entropy_overlay():
    pe = build_pe([Sec(".text", low_entropy(0x1000), R | X | CODE)], overlay=noise(0x2000))
    assert "FR060" in rule_ids(analyze_bytes(pe))


def test_ep_outside_sections():
    pe = build_pe([Sec(".text", low_entropy(0x1000), R | X | CODE)], ep_offset=0x50000)
    assert "FR020" in rule_ids(analyze_bytes(pe))


def test_unsupported_input():
    with pytest.raises(UnsupportedFormatError):
        analyze_bytes(b"%PDF-1.7" + b"\x00" * 100)
    with pytest.raises(UnsupportedFormatError):
        analyze_bytes(b"\x7fELF" + b"\x00" * 100)  # broken ELF header
    with pytest.raises(NotPEError):
        analyze_bytes(b"MZ" + b"\x00" * 10)


# --- rule-level tests on the data model ------------------------------------

def make_info(imports, **kw) -> PEInfo:
    text = Section(".text", 0x1000, 0x1000, 0x1000, R | X | CODE, 6.0)
    return PEInfo(sha256="0" * 64, size=0x3000, is_64bit=False, entry_point=0x1000,
                  sections=[text], imports=imports, **kw)


def test_sparse_loader_imports():
    info = make_info({"kernel32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualAlloc",
                                       "ExitProcess"]})
    r = evaluate(info)
    f = next(f for f in r.findings if f.rule_id == "FR041")
    assert "virtualalloc" in f.detail


def test_rich_imports_not_flagged():
    funcs = [f"Func{i}" for i in range(80)] + ["LoadLibraryA", "GetProcAddress"]
    r = evaluate(make_info({"kernel32.dll": funcs}))
    assert "FR041" not in rule_ids(r) and "FR040" not in rule_ids(r)
    assert r.verdict == "clean"


# --- CLI -------------------------------------------------------------------

def test_cli_json_and_fail_score(tmp_path, capsys):
    packed = build_pe([
        Sec("UPX0", b"", R | W | X | CODE, vsize=0x10000),
        Sec("UPX1", UPX_X86_EP + noise(0x2000), R | W | X | CODE),
    ], ep_section=1)
    (tmp_path / "a.exe").write_bytes(packed)
    (tmp_path / "notes.txt").write_text("not a binary")

    rc = main([str(tmp_path), "--json", "--fail-score", "60"])
    out = capsys.readouterr().out.strip().splitlines()
    assert rc == 2
    assert len(out) == 1  # the .txt file is skipped
    rec = json.loads(out[0])
    assert rec["verdict"] == "packed" and rec["packers"] == ["UPX"]


def test_cli_clean_exit_zero(tmp_path, capsys):
    pe = build_pe([Sec(".text", low_entropy(0x1000), R | X | CODE)])
    f = tmp_path / "ok.exe"
    f.write_bytes(pe)
    assert main([str(f), "--fail-score", "60", "--no-color"]) == 0
    assert "CLEAN" in capsys.readouterr().out
