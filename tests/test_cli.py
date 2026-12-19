"""Command-line interface, across all formats."""

from __future__ import annotations

import json
import shutil

import pytest

from furoshiki.cli import main

from helpers import APK_FIXTURES, ELF_FIXTURES, PE_FIXTURES


@pytest.fixture
def samples(tmp_path):
    """A directory with one file of every kind, plus a nested folder."""
    shutil.copy(PE_FIXTURES / "cli-64.exe", tmp_path / "plain.exe")
    shutil.copy(PE_FIXTURES / "cli-64.upx.exe", tmp_path / "packed.exe")
    shutil.copy(ELF_FIXTURES / "ninja.upx.elf", tmp_path / "packed.elf")
    shutil.copy(APK_FIXTURES / "shorty.apk", tmp_path / "app.apk")
    (tmp_path / "notes.txt").write_text("not a binary")
    (tmp_path / "sub").mkdir()
    shutil.copy(ELF_FIXTURES / "ninja.elf", tmp_path / "sub" / "plain.elf")
    return tmp_path


def records(capsys) -> list[dict]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def test_json_lines_for_mixed_directory(samples, capsys):
    assert main([str(samples), "--json"]) == 0
    got = {(r["format"], r["verdict"]) for r in records(capsys)}
    assert got == {("pe", "clean"), ("pe", "packed"), ("elf", "packed"), ("apk", "clean")}


def test_recursive_includes_subdirectories(samples, capsys):
    main([str(samples), "--json", "-r"])
    paths = {r["path"] for r in records(capsys)}
    assert str(samples / "sub" / "plain.elf") in paths
    assert not any(p.endswith(".txt") for p in paths)


def test_only_flagged_hides_clean(samples, capsys):
    main([str(samples), "--json", "--only-flagged"])
    assert {r["verdict"] for r in records(capsys)} == {"packed"}


@pytest.mark.parametrize("threshold,code", [(60, 2), (101, 0)])
def test_fail_score_exit_code(samples, threshold, code):
    assert main([str(samples), "--json", "--fail-score", str(threshold)]) == code


def test_clean_file_text_output(capsys):
    assert main([str(PE_FIXTURES / "cli-64.exe"), "--no-color", "--fail-score", "60"]) == 0
    assert capsys.readouterr().out.startswith("CLEAN")


def test_verbose_shows_details_and_regions(capsys):
    main([str(PE_FIXTURES / "cli-64.upx.exe"), "-v", "--no-color"])
    out = capsys.readouterr().out
    assert "imphash=" in out and "rich_valid=yes" in out
    assert "sections:" in out and "UPX1" in out


def test_unsupported_single_file_reports_error(samples, capsys):
    assert main([str(samples / "notes.txt")]) == 0
    assert "unsupported format" in capsys.readouterr().err
