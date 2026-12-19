"""APK support: real F-Droid app plus synthetic protector shapes."""

from __future__ import annotations

import io
import json
import random
import time
import zipfile
from pathlib import Path

import pytest

from furoshiki import analyze_bytes
from furoshiki.apk import parse
from furoshiki.cli import main
from furoshiki.dex import parse as parse_dex
from furoshiki.errors import UnsupportedFormatError

from apk_builder import build_apk, build_dex

FIXTURES = Path(__file__).parent / "fixtures"
rng = random.Random(42)


def noise(n: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n))


def ids(r) -> set[str]:
    return {f.rule_id for f in r.findings}


# --- real sample -----------------------------------------------------------

def test_real_fdroid_apk_is_clean():
    r = analyze_bytes((FIXTURES / "shorty.apk").read_bytes())
    assert r.format == "apk"
    assert r.score == 0, r.findings
    assert r.details["dex_classes"]["classes.dex"] > 0


def test_real_dex_checksum_valid():
    with zipfile.ZipFile(FIXTURES / "shorty.apk") as zf:
        d = parse_dex(zf.read("classes.dex"))
    assert d.valid and d.checksum_ok and d.version == "035"


def test_modified_real_dex_detected():
    with zipfile.ZipFile(FIXTURES / "shorty.apk") as zf:
        files = [(i.filename, zf.read(i)) for i in zf.infolist()]
    files = [(n, d[:-1] + bytes([d[-1] ^ 0xFF]) if n == "classes.dex" else d)
             for n, d in files]
    r = analyze_bytes(build_apk(files))
    assert "FR211" in ids(r)


# --- DEX parser ------------------------------------------------------------

def test_dex_parser():
    d = parse_dex(build_dex(class_defs=7))
    assert d.valid and d.checksum_ok and d.class_defs == 7
    assert not parse_dex(noise(0x200)).valid
    assert not parse_dex(b"dex\n035\x00").valid  # truncated


# --- protector shapes ------------------------------------------------------

def test_360_jiagu_shape():
    apk = build_apk({
        "classes.dex": build_dex(class_defs=3, extra=b"Lcom/stub/StubApp;\x00"),
        "assets/libjiagu.so": noise(0x30000),
        "assets/libjiagu_a64.so": noise(0x30000),
    })
    r = analyze_bytes(apk)
    assert r.packers == ["360 Jiagu"]
    assert {"FR201", "FR202", "FR212", "FR220"} <= ids(r)
    assert r.verdict == "packed"


def test_stub_class_in_utf16_manifest():
    manifest = b"\x03\x00" + "com.tencent.StubShell.TxAppEntry".encode("utf-16-le")
    apk = build_apk({"classes.dex": build_dex()}, manifest=manifest)
    r = analyze_bytes(apk)
    assert r.packers == ["Tencent Legu"]


def test_prefix_file_name():
    apk = build_apk({"classes.dex": build_dex(),
                     "lib/arm64-v8a/libshella-4.1.0.29.so": b"\x00" * 64})
    assert "Tencent Legu" in analyze_bytes(apk).packers


def test_anonymous_shell_detected_by_heuristics():
    apk = build_apk({
        "classes.dex": build_dex(class_defs=2),
        "assets/a.bin": noise(0x40000),
        "assets/b/c.dex": build_dex(class_defs=500),
    })
    r = analyze_bytes(apk)
    assert r.packers == []
    assert {"FR212", "FR220", "FR221"} <= ids(r)
    assert r.verdict == "suspicious"


def test_encrypted_main_dex():
    apk = build_apk({"classes.dex": noise(0x8000), "assets/x.dat": noise(0x40000)})
    r = analyze_bytes(apk)
    assert "FR210" in ids(r)
    assert r.verdict in ("suspicious", "packed")


def test_missing_main_dex():
    r = analyze_bytes(build_apk({"assets/x.txt": b"hi"}))
    assert "FR210" in ids(r)


def test_packed_native_library_reuses_elf_rules():
    upx_so = (FIXTURES / "ninja.upx.elf").read_bytes()
    apk = build_apk({"classes.dex": build_dex(), "lib/x86_64/libnative.so": upx_so})
    r = analyze_bytes(apk)
    f = next(f for f in r.findings if f.rule_id == "FR230")
    assert "libnative.so" in f.detail and f.packer == "UPX"


def test_plain_native_library_not_flagged():
    so = (FIXTURES / "ninja.elf").read_bytes()
    apk = build_apk({"classes.dex": build_dex(), "lib/x86_64/libnative.so": so})
    assert "FR230" not in ids(analyze_bytes(apk))


def test_compressed_media_assets_not_flagged():
    apk = build_apk({"classes.dex": build_dex(), "assets/video.mp4": noise(0x40000),
                     "assets/img.webp": noise(0x40000)})
    assert analyze_bytes(apk).score == 0


# --- ZIP tricks ------------------------------------------------------------

def test_fake_encryption_flag():
    apk = build_apk({"classes.dex": build_dex(), "res/a.xml": b"<a/>"}, encrypted={"res/a.xml"})
    r = analyze_bytes(apk)
    assert "FR240" in ids(r)


def test_duplicate_entries():
    apk = build_apk([("classes.dex", build_dex()), ("res/a.png", b"1"), ("res/a.png", b"2")])
    assert "FR241" in ids(analyze_bytes(apk))


def test_zip_bomb_entry_is_capped():
    apk = build_apk({"classes.dex": build_dex(), "assets/big.bin": b"\x00" * (64 * 1024 * 1024)})
    t = time.monotonic()
    info = parse(apk)
    assert time.monotonic() - t < 5
    assert next(e for e in info.entries if e.name == "assets/big.bin").size == 64 * 1024 * 1024


# --- format detection ------------------------------------------------------

def test_plain_zip_is_not_apk():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", "hello")
    with pytest.raises(UnsupportedFormatError):
        analyze_bytes(buf.getvalue())


def test_cli_json_for_apk(tmp_path, capsys):
    (tmp_path / "app.apk").write_bytes((FIXTURES / "shorty.apk").read_bytes())
    assert main([str(tmp_path / "app.apk"), "--json"]) == 0
    rec = json.loads(capsys.readouterr().out)
    assert rec["format"] == "apk" and rec["verdict"] == "clean"


def test_corrupt_apks_never_crash():
    """Regression: corrupt deflate streams / bad ZIP versions used to raise."""
    base = (FIXTURES / "shorty.apk").read_bytes()
    r = random.Random(1)
    for i in range(150):
        d = bytearray(base[:r.randrange(4, len(base))] if i % 3 == 0 else base)
        for _ in range(r.randrange(1, 30)):
            d[r.randrange(len(d))] = r.getrandbits(8)
        try:
            analyze_bytes(bytes(d))
        except UnsupportedFormatError:
            pass
